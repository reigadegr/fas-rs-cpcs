use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    fs, io,
    num::NonZeroU32,
    os::fd::{AsFd, AsRawFd, RawFd},
    path::Path,
    ptr,
    sync::mpsc::RecvTimeoutError,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use aya::{
    Ebpf, include_bytes_aligned,
    maps::{Array, HashMap as UserHashMap, IterableMap, Map, MapData, RingBuf},
    programs::{Program, TracePoint, UProbe, uprobe::UProbeScope},
};
use cpcs_analyzer_common::{DagThreadMetrics, Event, EventKind};
use ctor::ctor;
use log::warn;
use mio::{Events, Interest, Poll, Token, event::Event as MioEvent, unix::SourceFd};
use num_traits::ToPrimitive;

pub type Pid = i32;

const EVENT_MAX: usize = 1024;
const MAX_CPUS: u32 = 32;
const DAG_BANKS: u32 = 8;
const INVALID_POLICY: u32 = u32::MAX;
const BATCH_ELEMS: usize = 1024;
const BPF_MAP_LOOKUP_AND_DELETE_BATCH: u32 = 25;
const DIRECT_PROBE_STALE_AFTER: Duration = Duration::from_millis(300);

const DEFAULT_UPROBE_SYMBOL: &str =
    "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferiPNS_24SurfaceQueueBufferOutputE";
const LEGACY_UPROBE_SYMBOL: &str = "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferi";
/// Android 17 起 `Surface::queueBuffer(ANativeWindowBuffer*, int)` 被改名为
/// `hook_queueBuffer(ANativeWindow*, ANativeWindowBuffer*, int)`，仍是
/// `ANativeWindow` 每提交一帧的入口，因此作为同一语义的替代挂载点。
const ANDROID17_UPROBE_SYMBOL: &str =
    "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi";
/// 上一条符号缺失时的兜底：`hook_queueBuffer` 的内部实现。
const ANDROID17_INTERNAL_UPROBE_SYMBOL: &str =
    "_ZN7android7Surface19queueBufferInternalEP13ANativeWindowP19ANativeWindowBufferi";
const DEFAULT_UPROBE_LIB: &str = "/system/lib64/libgui.so";

/// eBPF 程序与 ring buffer 的名字，需与 `cpcs-analyzer-ebpf` 中的声明一致。
const FRAME_PROGRAM: &str = "frame_point";
const RING_BUF_MAP: &str = "FRAME_RING";

/// 取出名为 `name` 的 eBPF map，并转换成目标类型。
///
/// map 名字是编译期常量，取不到说明用户态与 eBPF 产物版本不一致，
/// 这里返回带名字的错误而不是 panic，便于定位。
fn bpf_map<'a, T>(ebpf: &'a mut Ebpf, name: &str) -> Result<T>
where
    T: TryFrom<&'a mut Map>,
    T::Error: Into<anyhow::Error>,
{
    let map = ebpf
        .map_mut(name)
        .ok_or_else(|| anyhow!("bpf map `{name}` not found"))?;
    T::try_from(map).map_err(Into::into)
}

/// 取出名为 `name` 的 eBPF 程序，并转换成目标类型。
fn bpf_program<'a, T>(ebpf: &'a mut Ebpf, name: &str) -> Result<T>
where
    T: TryFrom<&'a mut Program>,
    T::Error: Into<anyhow::Error>,
{
    let program = ebpf
        .program_mut(name)
        .ok_or_else(|| anyhow!("bpf program `{name}` not found"))?;
    T::try_from(program).map_err(Into::into)
}

/// 拆分 eBPF 侧编码的 64 位 key：高 32 位是前驱/线程 id，低 32 位是后继/policy。
///
/// 用字节拆分而不是 `as` 强转，保证在任意位宽下都不会截断或符号扩展。
const fn split_key(key: u64) -> (u32, u32) {
    let bytes = key.to_be_bytes();
    (
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    )
}

/// 把 `[0, 1]` 区间内的权重变成 Q32 定点数（`1.0` 对应 `2^32`）。
///
/// 用 `ToPrimitive` 的受检转换代替 `as`，越界或非有限值退化为 0。
#[must_use]
fn weight_to_q32(weight: f64) -> u128 {
    const Q32: f64 = 4_294_967_296.0;
    let scaled = (weight * Q32).round();
    scaled.to_u64().map_or(0, u128::from)
}

/// 按权重缩放纳秒计数并四舍五入回 `u64`。
///
/// `value` 是单帧内的纳秒累加值，`weight` 由关键子图计算得到、落在 `[0, 1]`
/// 区间。缩放走 `u128` 定点乘法，不做浮点到整数的截断转换。
fn scale_ns(value: u64, weight: f64) -> u64 {
    if !weight.is_finite() || weight <= 0.0 {
        return 0;
    }
    // 权重饱和到 1，保证结果不超出 `value`；u128 乘积最大 2^96，不会溢出
    let product = u128::from(value) * weight_to_q32(weight.min(1.0));
    let scaled = (product + (1 << 31)) >> 32;
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

#[ctor(unsafe)]
fn ebpf_workaround() {
    let _ = rustix::process::setrlimit(
        rustix::process::Resource::Memlock,
        rustix::process::Rlimit {
            current: None,
            maximum: None,
        },
    );
}

#[derive(Debug, Clone)]
pub struct PolicyWeights {
    pub pid: i32,
    pub frame_id: u64,
    pub confidence: f64,
    pub policy_weights: HashMap<i32, f64>,
}

#[derive(Debug, Clone)]
pub struct TimedPolicyWeights {
    pub received_at: Instant,
    pub data: PolicyWeights,
}

#[derive(Debug, Clone)]
pub struct AnalyzerConfig {
    pub uprobe_symbol: String,
    pub uprobe_lib: String,
    pub direct_probe_fallback: bool,
    pub ema_lambda: f64,
    pub rq_weight: f64,
    pub futex_weight: f64,
    pub exec_weight: f64,
    pub subgraph_slack_ns: u64,
    pub subgraph_tau_ns: u64,
    pub norm_mix: f64,
    pub min_cluster_weight: f64,
    pub stale_timeout: Duration,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            uprobe_symbol: DEFAULT_UPROBE_SYMBOL.to_string(),
            uprobe_lib: DEFAULT_UPROBE_LIB.to_string(),
            // Use direct probing only as stale-data fallback to handle devices
            // where poll readiness may be sparse.
            direct_probe_fallback: true,
            ema_lambda: 0.8,
            // Runqueue delay is retained for diagnosis, but does not directly
            // participate in DVFS weight scoring by default.
            rq_weight: 0.0,
            // Futex time remains part of DAG/critical-subgraph extraction, but
            // does not directly participate in DVFS weight scoring.
            futex_weight: 0.0,
            exec_weight: 1.0,
            subgraph_slack_ns: 300_000,
            subgraph_tau_ns: 300_000,
            norm_mix: 0.3,
            min_cluster_weight: 0.05,
            // Keep last CPCS weights a bit longer to avoid control jitter when
            // analyzer updates are briefly sparse on some devices.
            stale_timeout: Duration::from_secs(2),
        }
    }
}

pub struct Analyzer {
    poll: Option<Poll>,
    map: HashMap<Pid, AnalyzeTarget>,
    buffer: VecDeque<Pid>,
    latest: HashMap<Pid, TimedPolicyWeights>,
    cfg: AnalyzerConfig,
    cpu_policy: HashMap<u32, u32>,
    policy_ids: Vec<u32>,
    policy_capacity: HashMap<u32, f64>,
}

impl Analyzer {
    pub fn new() -> Result<Self> {
        Self::with_config(AnalyzerConfig::default())
    }

    pub fn with_config(cfg: AnalyzerConfig) -> Result<Self> {
        validate_config(&cfg)?;
        let cpu_policy = load_cpu_policy_map()?;
        let policy_ids = sorted_policies(&cpu_policy);
        let policy_capacity = load_policy_capacity(&cpu_policy);

        Ok(Self {
            poll: None,
            map: HashMap::new(),
            buffer: VecDeque::with_capacity(EVENT_MAX),
            latest: HashMap::new(),
            cfg,
            cpu_policy,
            policy_ids,
            policy_capacity,
        })
    }

    pub fn attach_app(&mut self, pid: i32) -> Result<()> {
        if self.contains(pid) {
            return Ok(());
        }

        let target = AnalyzeTarget::new(
            pid,
            self.cfg.clone(),
            &self.cpu_policy,
            self.policy_ids.clone(),
            self.policy_capacity.clone(),
        )?;
        self.map.insert(pid, target);
        self.register_poll()?;

        Ok(())
    }

    pub fn detach_app(&mut self, pid: i32) -> Result<()> {
        if !self.contains(pid) {
            return Ok(());
        }

        self.map.remove(&pid);
        self.buffer.retain(|buffer_pid| *buffer_pid != pid);
        self.latest.remove(&pid);
        self.register_poll()?;

        Ok(())
    }

    pub fn detach_apps(&mut self) {
        self.map.clear();
        self.buffer.clear();
        self.latest.clear();
        self.poll = None;
    }

    pub fn recv_timeout(
        &mut self,
        timeout: Duration,
    ) -> std::result::Result<(i32, PolicyWeights), RecvTimeoutError> {
        let deadline = Instant::now() + timeout;
        let mut polled_once = false;

        'recv: loop {
            while let Some(pid) = self.buffer.pop_front() {
                if let Some(weights) = self.process_pid_update(pid) {
                    break 'recv Ok((pid, weights));
                }
            }

            let now = Instant::now();
            let timed_out = now >= deadline;
            if timed_out && polled_once {
                if let Some((pid, weights)) = self.try_direct_probe() {
                    break 'recv Ok((pid, weights));
                }
                break Err(RecvTimeoutError::Timeout);
            }

            let remain = if timed_out {
                Duration::ZERO
            } else {
                deadline.duration_since(now)
            };
            let mut events = Events::with_capacity(EVENT_MAX);
            let Some(poll) = self.poll.as_mut() else {
                break Err(RecvTimeoutError::Timeout);
            };

            match poll.poll(&mut events, Some(remain)) {
                Ok(()) => {
                    polled_once = true;
                    if events.is_empty() {
                        if timed_out {
                            if let Some((pid, weights)) = self.try_direct_probe() {
                                break 'recv Ok((pid, weights));
                            }
                            break Err(RecvTimeoutError::Timeout);
                        }
                        continue;
                    }
                    self.buffer.extend(events.iter().map(event_to_pid));
                }
                Err(e) => {
                    warn!("cpcs poll failed: {e}");
                    break Err(RecvTimeoutError::Disconnected);
                }
            }
        }
    }

    #[must_use]
    pub fn latest_for(&self, pid: i32) -> Option<&PolicyWeights> {
        let item = self.latest.get(&pid)?;
        if item.received_at.elapsed() > self.cfg.stale_timeout {
            return None;
        }
        Some(&item.data)
    }

    pub fn latest_or_poll(&mut self, pid: i32) -> Option<PolicyWeights> {
        match self.recv_timeout(Duration::ZERO) {
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                warn!("cpcs analyzer disconnected while fetching weights");
            }
        }
        self.latest_for(pid).cloned()
    }

    #[must_use]
    pub fn contains(&self, pid: Pid) -> bool {
        self.map.contains_key(&pid)
    }

    pub fn pids(&self) -> impl Iterator<Item = Pid> + '_ {
        self.map.keys().copied()
    }

    fn register_poll(&mut self) -> Result<()> {
        if self.map.is_empty() {
            self.poll = None;
            return Ok(());
        }

        let poll = Poll::new()?;

        for (pid, handler) in &mut self.map {
            let token = usize::try_from(*pid)
                .with_context(|| format!("invalid pid as poll token: {pid}"))?;
            poll.registry().register(
                &mut SourceFd(&handler.ring.as_raw_fd()),
                Token(token),
                Interest::READABLE,
            )?;
        }

        self.poll = Some(poll);
        Ok(())
    }

    fn process_pid_update(&mut self, pid: i32) -> Option<PolicyWeights> {
        let update_result = {
            let target = self.map.get_mut(&pid)?;
            target.update()
        };

        let weights = match update_result {
            Ok(UpdateOutcome::Weights(weights)) => weights,
            Ok(UpdateOutcome::Skipped | UpdateOutcome::RingEmpty) => return None,
            Err(e) => {
                warn!("cpcs update failed for pid={pid}: {e:#}");
                let _ = self.detach_app(pid);
                return None;
            }
        };

        let now = Instant::now();
        self.latest.insert(
            pid,
            TimedPolicyWeights {
                received_at: now,
                data: weights.clone(),
            },
        );
        Some(weights)
    }

    fn should_direct_probe(&self) -> bool {
        if !self.cfg.direct_probe_fallback {
            return false;
        }
        self.map.keys().any(|pid| {
            self.latest
                .get(pid)
                .is_none_or(|item| item.received_at.elapsed() >= DIRECT_PROBE_STALE_AFTER)
        })
    }

    fn direct_probe_once(&mut self) -> Option<(i32, PolicyWeights)> {
        let pids: Vec<_> = self.map.keys().copied().collect();
        for pid in pids {
            if let Some(weights) = self.process_pid_update(pid) {
                return Some((pid, weights));
            }
        }
        None
    }

    fn try_direct_probe(&mut self) -> Option<(i32, PolicyWeights)> {
        if !self.should_direct_probe() {
            return None;
        }
        self.direct_probe_once()
    }
}

fn validate_config(cfg: &AnalyzerConfig) -> Result<()> {
    if !(0.0..=1.0).contains(&cfg.ema_lambda) {
        return Err(anyhow!("ema_lambda must be in [0, 1]"));
    }
    if !(0.0..=1.0).contains(&cfg.norm_mix) {
        return Err(anyhow!("norm_mix must be in [0, 1]"));
    }
    if cfg.rq_weight < 0.0 || cfg.futex_weight < 0.0 || cfg.exec_weight < 0.0 {
        return Err(anyhow!("rq/futex/exec weights must be >= 0"));
    }
    if cfg.rq_weight + cfg.exec_weight <= 0.0 {
        return Err(anyhow!("at least one of rq/exec weight must be > 0"));
    }
    if cfg.subgraph_tau_ns == 0 {
        return Err(anyhow!("subgraph_tau_ns must be > 0"));
    }
    if cfg.min_cluster_weight < 0.0 {
        return Err(anyhow!("min_cluster_weight must be >= 0"));
    }
    Ok(())
}

struct AnalyzeTarget {
    pid: i32,
    uprobe: UprobeHandler,
    ring: RingBuf<MapData>,
    stats_map_fds: Vec<RawFd>,
    edge_map_fds: Vec<RawFd>,
    cfg: AnalyzerConfig,
    policy_ids: Vec<u32>,
    policy_capacity: HashMap<u32, f64>,
    ema_scores: HashMap<u32, f64>,
    frame_buf: DagFrame,
    key_buf: Vec<u64>,
    stats_value_buf: Vec<DagThreadMetrics>,
    edge_value_buf: Vec<u64>,
    stats_batch_enabled: bool,
    edge_batch_enabled: bool,
    last_tid_refresh: Instant,
}

enum UpdateOutcome {
    RingEmpty,
    Skipped,
    Weights(PolicyWeights),
}

impl AnalyzeTarget {
    fn new(
        pid: i32,
        cfg: AnalyzerConfig,
        cpu_policy: &HashMap<u32, u32>,
        policy_ids: Vec<u32>,
        policy_capacity: HashMap<u32, f64>,
    ) -> Result<Self> {
        let mut uprobe = UprobeHandler::attach_app(pid, &cfg)?;

        let tgid = u32::try_from(pid).with_context(|| format!("invalid pid: {pid}"))?;
        init_target_filters(uprobe.bpf_mut(), Some(tgid))?;
        init_cpu_policy_filters(uprobe.bpf_mut(), cpu_policy)?;
        init_dag_bank(uprobe.bpf_mut())?;
        let (stats_map_fds, edge_map_fds) = collect_dag_bank_fds(uprobe.bpf_mut())?;
        let ring = uprobe.take_ring()?;

        let mut ema_scores = HashMap::new();
        for policy in &policy_ids {
            ema_scores.insert(*policy, 0.0);
        }

        Ok(Self {
            pid,
            uprobe,
            ring,
            stats_map_fds,
            edge_map_fds,
            cfg,
            policy_ids,
            policy_capacity,
            ema_scores,
            frame_buf: DagFrame::default(),
            key_buf: Vec::with_capacity(4096),
            stats_value_buf: vec![DagThreadMetrics::default(); BATCH_ELEMS],
            edge_value_buf: vec![0; BATCH_ELEMS],
            stats_batch_enabled: true,
            edge_batch_enabled: true,
            last_tid_refresh: Instant::now(),
        })
    }

    fn update(&mut self) -> Result<UpdateOutcome> {
        if self.last_tid_refresh.elapsed() >= Duration::from_secs(2) {
            let pid =
                u32::try_from(self.pid).with_context(|| format!("invalid pid: {}", self.pid))?;
            refresh_target_tids(self.uprobe.bpf_mut(), pid)?;
            self.last_tid_refresh = Instant::now();
        }

        let event = {
            let Some(item) = self.ring.next() else {
                return Ok(UpdateOutcome::RingEmpty);
            };
            // Copy event out, then drop RingBufItem immediately so later mutable
            // borrows on `self` are not blocked by ring item lifetime.
            trans(&item)
        };

        if event.kind != EventKind::FramePoint as u8 {
            return Ok(UpdateOutcome::Skipped);
        }

        let closed_frame_id = event.arg0.saturating_sub(1);
        if closed_frame_id == 0 {
            return Ok(UpdateOutcome::Skipped);
        }

        let Ok(bank) = u32::try_from(event.arg1) else {
            return Ok(UpdateOutcome::Skipped);
        };
        if bank >= DAG_BANKS {
            return Ok(UpdateOutcome::Skipped);
        }
        let bank_frame_id = read_bank_frame_id(self.uprobe.bpf_mut(), bank)?;
        if bank_frame_id != closed_frame_id {
            return Ok(UpdateOutcome::Skipped);
        }

        collect_dag_frame(
            self.uprobe.bpf_mut(),
            bank,
            &self.stats_map_fds,
            &self.edge_map_fds,
            &mut self.frame_buf,
            &mut self.key_buf,
            &mut self.stats_value_buf,
            &mut self.edge_value_buf,
            &mut self.stats_batch_enabled,
            &mut self.edge_batch_enabled,
        )?;

        let cp = infer_critical_subgraph(
            &self.frame_buf,
            event.tid,
            self.cfg.subgraph_slack_ns,
            self.cfg.subgraph_tau_ns,
        );

        let critical_stats = critical_subgraph_to_frame_stats(&self.frame_buf, &cp);
        let rows = analyze_cluster_weights(
            &critical_stats,
            &self.policy_ids,
            &self.policy_capacity,
            &mut self.ema_scores,
            self.cfg.ema_lambda,
            self.cfg.rq_weight,
            self.cfg.futex_weight,
            self.cfg.exec_weight,
            self.cfg.norm_mix,
            self.cfg.min_cluster_weight,
        );

        let mut policy_weights = HashMap::new();
        for row in rows {
            let Ok(policy) = i32::try_from(row.policy) else {
                continue;
            };
            policy_weights.insert(policy, row.weight);
        }
        if policy_weights.is_empty() {
            return Ok(UpdateOutcome::Skipped);
        }

        Ok(UpdateOutcome::Weights(PolicyWeights {
            pid: self.pid,
            frame_id: closed_frame_id,
            confidence: critical_subgraph_confidence(&cp),
            policy_weights,
        }))
    }
}

struct UprobeHandler {
    bpf: Ebpf,
}

impl Drop for UprobeHandler {
    fn drop(&mut self) {
        if let Ok(program) = self.get_uprobe_program() {
            let _ = program.unload();
        }
    }
}

impl UprobeHandler {
    fn attach_app(pid: i32, cfg: &AnalyzerConfig) -> Result<Self> {
        let mut bpf = load_bpf()?;

        attach_frame_uprobe(&mut bpf, pid, cfg)?;
        attach_sched_tracepoints(&mut bpf)?;
        attach_futex_tracepoints(&mut bpf)?;

        Ok(Self { bpf })
    }

    fn take_ring(&mut self) -> Result<RingBuf<MapData>> {
        let map = self
            .bpf
            .take_map(RING_BUF_MAP)
            .ok_or_else(|| anyhow!("bpf map `{RING_BUF_MAP}` not found"))?;
        let ring: RingBuf<MapData> = RingBuf::try_from(map)?;
        Ok(ring)
    }

    const fn bpf_mut(&mut self) -> &mut Ebpf {
        &mut self.bpf
    }

    fn get_uprobe_program(&mut self) -> Result<&mut UProbe> {
        bpf_program(&mut self.bpf, FRAME_PROGRAM)
    }
}

fn load_bpf() -> Result<Ebpf> {
    #[cfg(debug_assertions)]
    let bpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/ebpf_target/bpfel-unknown-none/debug/cpcs-analyzer"
    )))?;

    #[cfg(not(debug_assertions))]
    let bpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/ebpf_target/bpfel-unknown-none/release/cpcs-analyzer"
    )))?;

    Ok(bpf)
}

/// uprobe 目标库的候选路径，按优先级排列。
///
/// 同一个库在 Android 上可能来自 system 分区或 APEX，也可能按 32/64 位落在
/// `lib32`/`lib64`，配置里的绝对路径未必是目标进程实际映射的那一份。只传裸
/// 文件名时 aya 会读 `/proc/<pid>/maps`（再退回 ld.so.cache）定位进程真正加载
/// 的路径，因此优先用它，最后才退回配置的路径本身。
fn uprobe_targets(configured: &str) -> Vec<&Path> {
    let path = Path::new(configured);
    let mut targets = Vec::with_capacity(2);
    if let Some(name) = path.file_name() {
        let name = Path::new(name);
        if name != path {
            targets.push(name);
        }
    }
    targets.push(path);
    targets
}

fn attach_frame_uprobe(bpf: &mut Ebpf, pid: i32, cfg: &AnalyzerConfig) -> Result<()> {
    let program: &mut UProbe = bpf_program(bpf, FRAME_PROGRAM)?;
    program.load()?;
    let pid = NonZeroU32::new(pid.try_into().map_err(|_| anyhow!("invalid pid: {pid}"))?)
        .ok_or_else(|| anyhow!("invalid pid: {pid}"))?;

    // Mirror frame-analyzer's proven attach order for Android compatibility;
    // Android 17 的两个替代挂载点排在最后，只在旧符号缺失时才启用。
    let known = [
        LEGACY_UPROBE_SYMBOL,
        DEFAULT_UPROBE_SYMBOL,
        ANDROID17_UPROBE_SYMBOL,
        ANDROID17_INTERNAL_UPROBE_SYMBOL,
    ];
    let mut candidates = known.to_vec();
    if !known.contains(&cfg.uprobe_symbol.as_str()) {
        candidates.insert(0, cfg.uprobe_symbol.as_str());
    }

    let targets = uprobe_targets(&cfg.uprobe_lib);
    let mut seen = HashSet::new();
    let mut failures = Vec::new();

    for symbol in candidates {
        if !seen.insert(symbol) {
            continue;
        }

        for target in &targets {
            match program.attach([symbol], target, UProbeScope::OneProcess(pid)) {
                Ok(_) => {
                    log::debug!("attach frame_point: {symbol} @ {}", target.display());
                    return Ok(());
                }
                // aya 的 Display 会丢掉符号名与底层原因，这里用 Debug 保留全部细节
                Err(e) => failures.push(format!("{symbol} @ {}: {e:?}", target.display())),
            }
        }
    }

    Err(anyhow!(
        "attach frame_point failed, all candidates rejected: {}",
        failures.join("; ")
    ))
}

fn attach_sched_tracepoints(bpf: &mut Ebpf) -> Result<()> {
    let program: &mut TracePoint = bpf_program(bpf, "sched_switch")?;
    program.load()?;
    program
        .attach("sched", "sched_switch")
        .map_err(|e| anyhow!("attach sched:sched_switch failed: {e}"))?;

    let program: &mut TracePoint = bpf_program(bpf, "sched_wakeup")?;
    program.load()?;
    program
        .attach("sched", "sched_wakeup")
        .map_err(|e| anyhow!("attach sched:sched_wakeup failed: {e}"))?;

    Ok(())
}

fn attach_futex_tracepoints(bpf: &mut Ebpf) -> Result<()> {
    if let Some((enter_evt, exit_evt)) = find_futex_syscall_pair() {
        let fast_result = (|| -> Result<()> {
            let exit_link = {
                let program: &mut TracePoint = bpf_program(bpf, "sys_exit_futex")?;
                program.load()?;
                program
                    .attach("syscalls", exit_evt)
                    .map_err(|e| anyhow!("attach syscalls:{exit_evt} failed: {e}"))?
            };

            let enter_result = {
                let program: &mut TracePoint = bpf_program(bpf, "sys_enter_futex")?;
                program.load()?;
                program
                    .attach("syscalls", enter_evt)
                    .map_err(|e| anyhow!("attach syscalls:{enter_evt} failed: {e}"))
            };

            if let Err(err) = enter_result {
                let program: &mut TracePoint = bpf_program(bpf, "sys_exit_futex")?;
                let _ = program.detach(exit_link);
                return Err(err);
            }

            Ok(())
        })();

        if fast_result.is_ok() {
            return Ok(());
        }

        if let Err(e) = fast_result {
            warn!("{e}; fallback to raw_syscalls");
        }
    }

    let program: &mut TracePoint = bpf_program(bpf, "raw_sys_enter")?;
    program.load()?;
    program
        .attach("raw_syscalls", "sys_enter")
        .map_err(|e| anyhow!("attach raw_syscalls:sys_enter failed: {e}"))?;

    let program: &mut TracePoint = bpf_program(bpf, "raw_sys_exit")?;
    program.load()?;
    program
        .attach("raw_syscalls", "sys_exit")
        .map_err(|e| anyhow!("attach raw_syscalls:sys_exit failed: {e}"))?;

    Ok(())
}

fn find_futex_syscall_pair() -> Option<(&'static str, &'static str)> {
    const CANDIDATES: [(&str, &str); 2] = [
        ("sys_enter_futex", "sys_exit_futex"),
        ("sys_enter_futex_time64", "sys_exit_futex_time64"),
    ];

    for (enter_evt, exit_evt) in CANDIDATES {
        if tracepoint_exists("syscalls", enter_evt) && tracepoint_exists("syscalls", exit_evt) {
            return Some((enter_evt, exit_evt));
        }
    }

    None
}

fn tracepoint_exists(category: &str, name: &str) -> bool {
    const BASES: [&str; 2] = [
        "/sys/kernel/tracing/events",
        "/sys/kernel/debug/tracing/events",
    ];

    for base in BASES {
        let id_path = Path::new(base).join(category).join(name).join("id");
        if id_path.exists() {
            return true;
        }
    }

    false
}

fn init_dag_bank(ebpf: &mut Ebpf) -> Result<()> {
    let mut frame_id: Array<&mut MapData, u64> = bpf_map(ebpf, "FRAME_ID")?;
    frame_id.set(0, &0u64, 0)?;

    let mut sample_active: Array<&mut MapData, u32> = bpf_map(ebpf, "SAMPLE_ACTIVE")?;
    sample_active.set(0, &0u32, 0)?;

    let mut dag_active_bank: Array<&mut MapData, u32> = bpf_map(ebpf, "DAG_ACTIVE_BANK")?;
    dag_active_bank.set(0, &0u32, 0)?;

    let mut bank_frame_id: Array<&mut MapData, u64> = bpf_map(ebpf, "BANK_FRAME_ID")?;
    for bank in 0..DAG_BANKS {
        bank_frame_id.set(bank, &0u64, 0)?;
    }

    Ok(())
}

fn init_cpu_policy_filters(ebpf: &mut Ebpf, cpu_policy: &HashMap<u32, u32>) -> Result<()> {
    let mut cpu_to_policy: Array<&mut MapData, u32> = bpf_map(ebpf, "CPU_TO_POLICY")?;

    for cpu in 0..MAX_CPUS {
        cpu_to_policy.set(cpu, &INVALID_POLICY, 0)?;
    }

    for (cpu, policy) in cpu_policy {
        if *cpu < MAX_CPUS {
            cpu_to_policy.set(*cpu, policy, 0)?;
        }
    }

    Ok(())
}

fn init_target_filters(ebpf: &mut Ebpf, pid: Option<u32>) -> Result<()> {
    let mut target_tgid: Array<&mut MapData, u32> = bpf_map(ebpf, "TARGET_TGID")?;
    let tgid = pid.unwrap_or(0);
    target_tgid.set(0, &tgid, 0)?;

    let mut target_tids: UserHashMap<&mut MapData, u32, u8> = bpf_map(ebpf, "TARGET_TIDS")?;
    for tid in list_task_tids(tgid)? {
        let _ = target_tids.insert(&tid, &1u8, 0);
    }

    Ok(())
}

fn refresh_target_tids(ebpf: &mut Ebpf, pid: u32) -> Result<()> {
    let tids = list_task_tids(pid)?;
    let live: HashSet<u32> = tids.iter().copied().collect();

    let mut target_tids: UserHashMap<&mut MapData, u32, u8> = bpf_map(ebpf, "TARGET_TIDS")?;

    let mut stale = Vec::new();
    for item in target_tids.keys() {
        let tid = item?;
        if !live.contains(&tid) {
            stale.push(tid);
        }
    }
    for tid in stale {
        let _ = target_tids.remove(&tid);
    }

    for tid in tids {
        let _ = target_tids.insert(&tid, &1u8, 0);
    }

    Ok(())
}

fn list_task_tids(pid: u32) -> Result<Vec<u32>> {
    let dir = format!("/proc/{pid}/task");
    let mut tids = Vec::new();

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Ok(tid) = name.parse::<u32>() {
            tids.push(tid);
        }
    }

    Ok(tids)
}

/// 纳秒累加值。字段名不再带 `_ns` 后缀，单位由该别名承担。
type Ns = u64;

#[derive(Default)]
struct DagFrame {
    thread_exec: HashMap<u32, Ns>,
    thread_rq_delay: HashMap<u32, Ns>,
    thread_futex_wait: HashMap<u32, Ns>,
    thread_policy_exec: HashMap<(u32, u32), Ns>,
    thread_policy_rq_delay: HashMap<(u32, u32), Ns>,
    thread_policy_futex_wait: HashMap<(u32, u32), Ns>,
    edges: HashMap<(u32, u32), Ns>,
}

impl DagFrame {
    fn clear(&mut self) {
        self.thread_exec.clear();
        self.thread_rq_delay.clear();
        self.thread_futex_wait.clear();
        self.thread_policy_exec.clear();
        self.thread_policy_rq_delay.clear();
        self.thread_policy_futex_wait.clear();
        self.edges.clear();
    }

    fn thread_total_ns(&self, tid: u32) -> u64 {
        self.thread_exec.get(&tid).copied().unwrap_or(0)
            + self.thread_rq_delay.get(&tid).copied().unwrap_or(0)
            + self.thread_futex_wait.get(&tid).copied().unwrap_or(0)
    }
}

/// 按 policy 聚合的三个纳秒维度，与 `DagFrame` 的线程维度一一对应。
#[derive(Default)]
struct FrameStats {
    exec: HashMap<u32, Ns>,
    rq_delay: HashMap<u32, Ns>,
    futex_wait: HashMap<u32, Ns>,
}

impl FrameStats {
    fn new() -> Self {
        Self::default()
    }
}

struct CriticalSubgraphResult {
    node_weights: HashMap<u32, f64>,
    best_path_ns: u64,
    node_total_ns: u64,
}

struct PolicyWeightRow {
    policy: u32,
    weight: f64,
    smooth_raw_score: f64,
    smooth_norm_score: f64,
}

#[allow(clippy::too_many_arguments)]
fn collect_dag_frame(
    ebpf: &mut Ebpf,
    bank: u32,
    stats_map_fds: &[RawFd],
    edge_map_fds: &[RawFd],
    frame: &mut DagFrame,
    keys_buf: &mut Vec<u64>,
    stats_value_buf: &mut Vec<DagThreadMetrics>,
    edge_value_buf: &mut Vec<u64>,
    stats_batch_enabled: &mut bool,
    edge_batch_enabled: &mut bool,
) -> Result<()> {
    frame.clear();

    let (stats_name, edge_name) =
        dag_bank_map_names(bank).ok_or_else(|| anyhow!("invalid dag bank: {bank}"))?;
    let bank_idx = bank as usize;
    let stats_map_fd = stats_map_fds.get(bank_idx).copied();
    let edge_map_fd = edge_map_fds.get(bank_idx).copied();

    pull_tid_policy_stats_map(
        ebpf,
        stats_name,
        stats_map_fd,
        frame,
        keys_buf,
        stats_value_buf,
        stats_batch_enabled,
    )?;
    pull_edge_map(
        ebpf,
        edge_name,
        edge_map_fd,
        &mut frame.edges,
        keys_buf,
        edge_value_buf,
        edge_batch_enabled,
    )?;

    Ok(())
}

fn read_bank_frame_id(ebpf: &mut Ebpf, bank: u32) -> Result<u64> {
    let bank_frame_id: Array<&mut MapData, u64> = bpf_map(ebpf, "BANK_FRAME_ID")?;
    Ok(bank_frame_id.get(&bank, 0).unwrap_or(0))
}

fn pull_tid_policy_stats_map(
    ebpf: &mut Ebpf,
    map_name: &str,
    map_fd: Option<RawFd>,
    frame: &mut DagFrame,
    keys_buf: &mut Vec<u64>,
    values_buf: &mut Vec<DagThreadMetrics>,
    batch_enabled: &mut bool,
) -> Result<()> {
    if *batch_enabled {
        if let Some(fd) = map_fd {
            match drain_tid_policy_stats_batch(fd, frame, keys_buf, values_buf) {
                Ok(()) => return Ok(()),
                Err(err) if is_batch_not_supported(&err) => {
                    *batch_enabled = false;
                }
                Err(err) => {
                    return Err(anyhow!("batch drain failed for {map_name}: {err}"));
                }
            }
        } else {
            *batch_enabled = false;
        }
    }

    let mut map: UserHashMap<&mut MapData, u64, DagThreadMetrics> = bpf_map(ebpf, map_name)?;

    keys_buf.clear();
    for item in &map {
        let (k, metrics) = item?;
        let (tid, policy) = split_key(k);
        append_tid_policy_metrics(frame, tid, policy, metrics);
        keys_buf.push(k);
    }

    for k in keys_buf.iter() {
        let _ = map.remove(k);
    }
    keys_buf.clear();

    Ok(())
}

fn pull_edge_map(
    ebpf: &mut Ebpf,
    map_name: &str,
    map_fd: Option<RawFd>,
    out: &mut HashMap<(u32, u32), u64>,
    keys_buf: &mut Vec<u64>,
    values_buf: &mut Vec<u64>,
    batch_enabled: &mut bool,
) -> Result<()> {
    if *batch_enabled {
        if let Some(fd) = map_fd {
            match drain_edge_map_batch(fd, out, keys_buf, values_buf) {
                Ok(()) => return Ok(()),
                Err(err) if is_batch_not_supported(&err) => {
                    *batch_enabled = false;
                }
                Err(err) => {
                    return Err(anyhow!("batch drain failed for {map_name}: {err}"));
                }
            }
        } else {
            *batch_enabled = false;
        }
    }

    let mut map: UserHashMap<&mut MapData, u64, u64> = bpf_map(ebpf, map_name)?;

    keys_buf.clear();
    for item in &map {
        let (k, v) = item?;
        let (pred, succ) = split_key(k);
        out.insert((pred, succ), v);
        keys_buf.push(k);
    }

    for k in keys_buf.iter() {
        let _ = map.remove(k);
    }
    keys_buf.clear();

    Ok(())
}

const fn dag_bank_map_names(bank: u32) -> Option<(&'static str, &'static str)> {
    match bank {
        0 => Some(("DAG_THREAD_POLICY_STATS_0", "DAG_EDGE_0")),
        1 => Some(("DAG_THREAD_POLICY_STATS_1", "DAG_EDGE_1")),
        2 => Some(("DAG_THREAD_POLICY_STATS_2", "DAG_EDGE_2")),
        3 => Some(("DAG_THREAD_POLICY_STATS_3", "DAG_EDGE_3")),
        4 => Some(("DAG_THREAD_POLICY_STATS_4", "DAG_EDGE_4")),
        5 => Some(("DAG_THREAD_POLICY_STATS_5", "DAG_EDGE_5")),
        6 => Some(("DAG_THREAD_POLICY_STATS_6", "DAG_EDGE_6")),
        7 => Some(("DAG_THREAD_POLICY_STATS_7", "DAG_EDGE_7")),
        _ => None,
    }
}

fn collect_dag_bank_fds(ebpf: &mut Ebpf) -> Result<(Vec<RawFd>, Vec<RawFd>)> {
    let mut stats_fds = Vec::with_capacity(DAG_BANKS as usize);
    let mut edge_fds = Vec::with_capacity(DAG_BANKS as usize);

    for bank in 0..DAG_BANKS {
        let (stats_name, edge_name) =
            dag_bank_map_names(bank).ok_or_else(|| anyhow!("invalid dag bank: {bank}"))?;

        let stats_fd = {
            let stats_map: UserHashMap<&mut MapData, u64, DagThreadMetrics> =
                bpf_map(ebpf, stats_name)?;
            stats_map.map().fd().as_fd().as_raw_fd()
        };
        stats_fds.push(stats_fd);

        let edge_fd = {
            let edge_map: UserHashMap<&mut MapData, u64, u64> = bpf_map(ebpf, edge_name)?;
            edge_map.map().fd().as_fd().as_raw_fd()
        };
        edge_fds.push(edge_fd);
    }

    Ok((stats_fds, edge_fds))
}

fn append_tid_policy_metrics(
    frame: &mut DagFrame,
    tid: u32,
    policy: u32,
    metrics: DagThreadMetrics,
) {
    if metrics.exec_ns > 0 {
        add_u64(&mut frame.thread_exec, tid, metrics.exec_ns);
        frame
            .thread_policy_exec
            .insert((tid, policy), metrics.exec_ns);
    }
    if metrics.rq_delay_ns > 0 {
        add_u64(&mut frame.thread_rq_delay, tid, metrics.rq_delay_ns);
        frame
            .thread_policy_rq_delay
            .insert((tid, policy), metrics.rq_delay_ns);
    }
    if metrics.futex_wait_ns > 0 {
        add_u64(&mut frame.thread_futex_wait, tid, metrics.futex_wait_ns);
        frame
            .thread_policy_futex_wait
            .insert((tid, policy), metrics.futex_wait_ns);
    }
}

fn drain_tid_policy_stats_batch(
    map_fd: RawFd,
    frame: &mut DagFrame,
    keys_buf: &mut Vec<u64>,
    values_buf: &mut Vec<DagThreadMetrics>,
) -> io::Result<()> {
    if keys_buf.len() < BATCH_ELEMS {
        keys_buf.resize(BATCH_ELEMS, 0);
    }
    if values_buf.len() < BATCH_ELEMS {
        values_buf.resize(BATCH_ELEMS, DagThreadMetrics::default());
    }

    let mut in_batch_token = 0u64;
    let mut has_in_batch = false;
    loop {
        let mut out_batch_token = 0u64;
        let (count, ended) = bpf_map_lookup_and_delete_batch(
            map_fd,
            has_in_batch.then_some(&in_batch_token),
            &mut out_batch_token,
            &mut keys_buf[..BATCH_ELEMS],
            &mut values_buf[..BATCH_ELEMS],
        )?;

        for idx in 0..count {
            let key = keys_buf[idx];
            let (tid, policy) = split_key(key);
            append_tid_policy_metrics(frame, tid, policy, values_buf[idx]);
        }

        if ended || count == 0 {
            break;
        }
        in_batch_token = out_batch_token;
        has_in_batch = true;
    }
    Ok(())
}

fn drain_edge_map_batch(
    map_fd: RawFd,
    out: &mut HashMap<(u32, u32), u64>,
    keys_buf: &mut Vec<u64>,
    values_buf: &mut Vec<u64>,
) -> io::Result<()> {
    if keys_buf.len() < BATCH_ELEMS {
        keys_buf.resize(BATCH_ELEMS, 0);
    }
    if values_buf.len() < BATCH_ELEMS {
        values_buf.resize(BATCH_ELEMS, 0);
    }

    let mut in_batch_token = 0u64;
    let mut has_in_batch = false;
    loop {
        let mut out_batch_token = 0u64;
        let (count, ended) = bpf_map_lookup_and_delete_batch(
            map_fd,
            has_in_batch.then_some(&in_batch_token),
            &mut out_batch_token,
            &mut keys_buf[..BATCH_ELEMS],
            &mut values_buf[..BATCH_ELEMS],
        )?;

        for idx in 0..count {
            let key = keys_buf[idx];
            let (pred, succ) = split_key(key);
            out.insert((pred, succ), values_buf[idx]);
        }

        if ended || count == 0 {
            break;
        }
        in_batch_token = out_batch_token;
        has_in_batch = true;
    }
    Ok(())
}

#[repr(C)]
struct BpfMapBatchAttr {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

/// 把 `bpf()` 批处理属性的整型字段转换错误包装成 `InvalidInput`。
///
/// 这些值来自缓冲区长度和文件描述符，正常范围内不会失败；一旦失败说明调用方
/// 传了非法参数，属于「永远不会发生但必须处理」的分支。
fn invalid_batch_input(err: std::num::TryFromIntError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, err)
}

fn bpf_map_lookup_and_delete_batch<V: Copy>(
    map_fd: RawFd,
    in_batch: Option<&u64>,
    out_batch: &mut u64,
    keys: &mut [u64],
    values: &mut [V],
) -> io::Result<(usize, bool)> {
    debug_assert_eq!(keys.len(), values.len());
    let mut attr = BpfMapBatchAttr {
        in_batch: in_batch.map_or(0, |token| std::ptr::from_ref::<u64>(token) as u64),
        out_batch: std::ptr::from_mut::<u64>(out_batch) as u64,
        keys: keys.as_mut_ptr() as u64,
        values: values.as_mut_ptr() as u64,
        count: u32::try_from(keys.len()).map_err(invalid_batch_input)?,
        map_fd: u32::try_from(map_fd).map_err(invalid_batch_input)?,
        elem_flags: 0,
        flags: 0,
    };

    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            libc::c_long::from(BPF_MAP_LOOKUP_AND_DELETE_BATCH),
            (&raw mut attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfMapBatchAttr>(),
        )
    };

    if ret >= 0 {
        return Ok((attr.count as usize, false));
    }

    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok((attr.count as usize, true));
    }
    Err(err)
}

fn is_batch_not_supported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
    )
}

fn infer_critical_subgraph(
    frame: &DagFrame,
    tail_tid: u32,
    slack_ns: u64,
    tau_ns: u64,
) -> CriticalSubgraphResult {
    let mut succ: HashMap<u32, Vec<(u32, u64)>> = HashMap::new();
    let mut pred: HashMap<u32, Vec<(u32, u64)>> = HashMap::new();

    for ((pred_tid, succ_tid), edge_ns) in &frame.edges {
        succ.entry(*pred_tid)
            .or_default()
            .push((*succ_tid, *edge_ns));
        pred.entry(*succ_tid)
            .or_default()
            .push((*pred_tid, *edge_ns));
    }

    let mut reachable = HashSet::new();
    let mut stack = vec![tail_tid];
    reachable.insert(tail_tid);
    while let Some(cur) = stack.pop() {
        if let Some(preds) = pred.get(&cur) {
            for (pred_tid, _) in preds {
                if reachable.insert(*pred_tid) {
                    stack.push(*pred_tid);
                }
            }
        }
    }

    let mut score_to_tail: HashMap<u32, u64> = HashMap::new();
    let mut visiting_tail = HashSet::new();
    for tid in &reachable {
        let _ = longest_score_to_tail(
            *tid,
            tail_tid,
            frame,
            &succ,
            &reachable,
            &mut score_to_tail,
            &mut visiting_tail,
        );
    }

    let mut score_to_head: HashMap<u32, u64> = HashMap::new();
    let mut visiting_head = HashSet::new();
    for tid in &reachable {
        let _ = longest_score_to_head(
            *tid,
            frame,
            &pred,
            &reachable,
            &mut score_to_head,
            &mut visiting_head,
        );
    }

    let tail_total_ns = frame.thread_total_ns(tail_tid);
    let best_path_ns = score_to_head
        .get(&tail_tid)
        .copied()
        .unwrap_or(tail_total_ns)
        .max(tail_total_ns);

    let longest_chain = build_longest_chain_from_tail(tail_tid, frame, &pred, &score_to_head);
    let longest_nodes: HashSet<u32> = longest_chain.iter().copied().collect();

    let tau = tau_ns.max(1) as f64;
    let mut near_weights = HashMap::new();

    for tid in &reachable {
        let own = frame.thread_total_ns(*tid);
        let head = score_to_head.get(tid).copied().unwrap_or(own);
        let tail = score_to_tail.get(tid).copied().unwrap_or(own);
        let through = head
            .saturating_add(tail)
            .saturating_sub(own)
            .min(best_path_ns);
        let slack = best_path_ns.saturating_sub(through);
        if slack <= slack_ns {
            let crit = (-(slack as f64) / tau).exp();
            near_weights.insert(*tid, crit);
        }
    }

    let mut node_weights = near_weights;
    for tid in &longest_nodes {
        let cur = node_weights.get(tid).copied().unwrap_or(0.0);
        node_weights.insert(*tid, cur.max(1.0));
    }
    if node_weights.is_empty() {
        node_weights.insert(tail_tid, 1.0);
    }

    let mut node_total_ns = 0u64;
    for tid in node_weights.keys() {
        node_total_ns = node_total_ns.saturating_add(frame.thread_total_ns(*tid));
    }

    CriticalSubgraphResult {
        node_weights,
        best_path_ns,
        node_total_ns,
    }
}

fn longest_score_to_tail(
    tid: u32,
    tail_tid: u32,
    frame: &DagFrame,
    succ: &HashMap<u32, Vec<(u32, u64)>>,
    reachable: &HashSet<u32>,
    memo: &mut HashMap<u32, u64>,
    visiting: &mut HashSet<u32>,
) -> u64 {
    if let Some(v) = memo.get(&tid) {
        return *v;
    }
    if !reachable.contains(&tid) {
        return 0;
    }

    let own = frame.thread_total_ns(tid);
    if tid == tail_tid {
        memo.insert(tid, own);
        return own;
    }

    if !visiting.insert(tid) {
        return own;
    }

    let mut best_succ = 0u64;
    if let Some(succs) = succ.get(&tid) {
        for (next_tid, edge_ns) in succs {
            if !reachable.contains(next_tid) {
                continue;
            }
            let next_score =
                longest_score_to_tail(*next_tid, tail_tid, frame, succ, reachable, memo, visiting);
            let cand = edge_ns.saturating_add(next_score);
            if cand > best_succ {
                best_succ = cand;
            }
        }
    }

    visiting.remove(&tid);
    let score = own.saturating_add(best_succ);
    memo.insert(tid, score);
    score
}

fn longest_score_to_head(
    tid: u32,
    frame: &DagFrame,
    pred: &HashMap<u32, Vec<(u32, u64)>>,
    reachable: &HashSet<u32>,
    memo: &mut HashMap<u32, u64>,
    visiting: &mut HashSet<u32>,
) -> u64 {
    if let Some(v) = memo.get(&tid) {
        return *v;
    }
    if !reachable.contains(&tid) {
        return 0;
    }

    let own = frame.thread_total_ns(tid);
    if !visiting.insert(tid) {
        return own;
    }

    let mut best_pred = 0u64;
    if let Some(preds) = pred.get(&tid) {
        for (prev_tid, edge_ns) in preds {
            if !reachable.contains(prev_tid) {
                continue;
            }
            let prev_score =
                longest_score_to_head(*prev_tid, frame, pred, reachable, memo, visiting);
            let cand = prev_score.saturating_add(*edge_ns);
            if cand > best_pred {
                best_pred = cand;
            }
        }
    }

    visiting.remove(&tid);
    let score = own.saturating_add(best_pred);
    memo.insert(tid, score);
    score
}

fn build_longest_chain_from_tail(
    tail_tid: u32,
    frame: &DagFrame,
    pred: &HashMap<u32, Vec<(u32, u64)>>,
    score_to_head: &HashMap<u32, u64>,
) -> Vec<u32> {
    let mut rev = vec![tail_tid];
    let mut seen = HashSet::new();
    seen.insert(tail_tid);

    let mut cur = tail_tid;
    for _ in 0..64 {
        let cur_own = frame.thread_total_ns(cur);
        let cur_head = score_to_head.get(&cur).copied().unwrap_or(cur_own);
        let target_gain = cur_head.saturating_sub(cur_own);

        let mut best_prev = None;
        let mut best_prev_gain = 0u64;
        if let Some(preds) = pred.get(&cur) {
            for (prev_tid, edge_ns) in preds {
                if seen.contains(prev_tid) {
                    continue;
                }
                let prev_head = score_to_head
                    .get(prev_tid)
                    .copied()
                    .unwrap_or_else(|| frame.thread_total_ns(*prev_tid));
                let gain = prev_head.saturating_add(*edge_ns);
                if gain > best_prev_gain {
                    best_prev_gain = gain;
                    best_prev = Some(*prev_tid);
                }
            }
        }

        let Some(prev_tid) = best_prev else {
            break;
        };

        if target_gain > 0 && best_prev_gain == 0 {
            break;
        }

        if !seen.insert(prev_tid) {
            break;
        }

        rev.push(prev_tid);
        cur = prev_tid;
    }

    rev.reverse();
    rev
}

fn critical_subgraph_to_frame_stats(
    frame: &DagFrame,
    subgraph: &CriticalSubgraphResult,
) -> FrameStats {
    let mut out = FrameStats::new();

    for ((tid, policy), value) in &frame.thread_policy_exec {
        if let Some(weight) = subgraph.node_weights.get(tid) {
            let weighted = scale_ns(*value, *weight);
            if weighted > 0 {
                add_u64(&mut out.exec, *policy, weighted);
            }
        }
    }

    for ((tid, policy), value) in &frame.thread_policy_rq_delay {
        if let Some(weight) = subgraph.node_weights.get(tid) {
            let weighted = scale_ns(*value, *weight);
            if weighted > 0 {
                add_u64(&mut out.rq_delay, *policy, weighted);
            }
        }
    }

    for ((tid, policy), value) in &frame.thread_policy_futex_wait {
        if let Some(weight) = subgraph.node_weights.get(tid) {
            let weighted = scale_ns(*value, *weight);
            if weighted > 0 {
                add_u64(&mut out.futex_wait, *policy, weighted);
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn analyze_cluster_weights(
    frame: &FrameStats,
    policies: &[u32],
    policy_capacity: &HashMap<u32, f64>,
    ema_scores: &mut HashMap<u32, f64>,
    ema_lambda: f64,
    rq_weight: f64,
    _futex_weight: f64,
    exec_weight: f64,
    norm_mix: f64,
    min_cluster_weight: f64,
) -> Vec<PolicyWeightRow> {
    let mut rows = Vec::with_capacity(policies.len());

    for policy in policies {
        let exec = *frame.exec.get(policy).unwrap_or(&0);
        let rq = *frame.rq_delay.get(policy).unwrap_or(&0);
        let raw_score = rq_weight.mul_add(rq as f64, exec_weight * exec as f64);
        let prev = *ema_scores.get(policy).unwrap_or(&0.0);
        let smooth_raw = (1.0 - ema_lambda).mul_add(raw_score, ema_lambda * prev);
        ema_scores.insert(*policy, smooth_raw);
        let capacity = policy_capacity.get(policy).copied().unwrap_or(1.0).max(1.0);
        let smooth_norm = smooth_raw / capacity;

        rows.push(PolicyWeightRow {
            policy: *policy,
            weight: 0.0,
            smooth_raw_score: smooth_raw,
            smooth_norm_score: smooth_norm,
        });
    }

    normalize_weights(&mut rows, min_cluster_weight, norm_mix);
    rows.sort_by(|a, b| {
        b.weight
            .partial_cmp(&a.weight)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    rows
}

fn normalize_weights(rows: &mut [PolicyWeightRow], min_cluster_weight: f64, norm_mix: f64) {
    if rows.is_empty() {
        return;
    }

    let sum_raw: f64 = rows.iter().map(|r| r.smooth_raw_score).sum();
    let sum_norm: f64 = rows.iter().map(|r| r.smooth_norm_score).sum();
    let uniform = 1.0 / rows.len() as f64;

    for row in rows.iter_mut() {
        let p_raw = if sum_raw > 0.0 {
            row.smooth_raw_score / sum_raw
        } else {
            uniform
        };

        let p_norm = if sum_norm > 0.0 {
            row.smooth_norm_score / sum_norm
        } else {
            uniform
        };

        row.weight = norm_mix.mul_add(p_norm, (1.0 - norm_mix) * p_raw);
    }

    let sum_mix: f64 = rows.iter().map(|r| r.weight).sum();
    if sum_mix > 0.0 {
        for row in rows.iter_mut() {
            row.weight /= sum_mix;
        }
    }

    let max_floor = 1.0 / rows.len() as f64;
    let floor = min_cluster_weight.min(max_floor).max(0.0);
    if floor > 0.0 {
        for row in rows.iter_mut() {
            if row.weight < floor {
                row.weight = floor;
            }
        }

        let sum2: f64 = rows.iter().map(|r| r.weight).sum();
        if sum2 > 0.0 {
            for row in rows.iter_mut() {
                row.weight /= sum2;
            }
        }
    }
}

fn critical_subgraph_confidence(subgraph: &CriticalSubgraphResult) -> f64 {
    if subgraph.best_path_ns == 0 {
        return 0.0;
    }

    (subgraph.node_total_ns as f64 / subgraph.best_path_ns as f64).clamp(0.0, 1.0)
}

fn load_cpu_policy_map() -> Result<HashMap<u32, u32>> {
    let mut map = HashMap::new();
    let base = "/sys/devices/system/cpu/cpufreq";

    for entry in fs::read_dir(base)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("policy") {
            continue;
        }

        let policy_id: u32 = name.trim_start_matches("policy").parse().unwrap_or(0);
        let related = entry.path().join("related_cpus");
        let data = fs::read_to_string(&related)?;
        for cpu_str in data.split_whitespace() {
            if let Ok(cpu_id) = cpu_str.parse::<u32>() {
                map.insert(cpu_id, policy_id);
            }
        }
    }

    if map.is_empty() {
        return Err(anyhow!("cpu->policy map is empty"));
    }

    Ok(map)
}

fn load_policy_capacity(cpu_policy: &HashMap<u32, u32>) -> HashMap<u32, f64> {
    let mut cpu_count: HashMap<u32, u32> = HashMap::new();
    for policy in cpu_policy.values() {
        cpu_count
            .entry(*policy)
            .and_modify(|v| *v = v.saturating_add(1))
            .or_insert(1);
    }

    let mut cap = HashMap::new();
    for policy in sorted_policies(cpu_policy) {
        let count = f64::from(*cpu_count.get(&policy).unwrap_or(&1));
        let path = format!("/sys/devices/system/cpu/cpufreq/policy{policy}/cpuinfo_max_freq");
        let freq_khz = fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse::<f64>().ok())
            .unwrap_or(0.0);
        let c = if freq_khz > 0.0 {
            freq_khz * count
        } else {
            count
        };
        cap.insert(policy, c.max(1.0));
    }

    cap
}

fn sorted_policies(cpu_policy: &HashMap<u32, u32>) -> Vec<u32> {
    let mut set = BTreeSet::new();
    for policy in cpu_policy.values() {
        set.insert(*policy);
    }
    set.into_iter().collect()
}

fn add_u64(map: &mut HashMap<u32, u64>, key: u32, delta: u64) {
    map.entry(key)
        .and_modify(|v| *v = v.saturating_add(delta))
        .or_insert(delta);
}

fn event_to_pid(event: &MioEvent) -> Pid {
    let Token(raw) = event.token();
    // token 是由 `pid as usize` 写入的（见 `register_poll`），PID 恒为正数，
    // 回读时转换失败只可能是 FPID 异常，返回 0 让调用方按无效 pid 忽略。
    i32::try_from(raw).unwrap_or_default()
}

const fn trans(buf: &[u8]) -> Event {
    unsafe { ptr::read_unaligned(buf.as_ptr().cast::<Event>()) }
}
