/*
 * Copyright (c) 2024 shadow3aaa@gitbub.com
 *
 * This file is part of frame-analyzer-ebpf.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
use std::num::NonZeroU32;

use aya::{
    Ebpf,
    maps::{MapData, RingBuf},
    programs::{UProbe, uprobe::UProbeScope},
};

use crate::{
    ebpf::load_bpf,
    error::{AnalyzerError, Result},
};

/// eBPF 程序与 map 的名字，需与 `frame-analyzer-ebpf` 中的声明保持一致。
const PROGRAM_NAME: &str = "frame_analyzer_ebpf";
const RING_BUF_MAP: &str = "RING_BUF";

/// 旧版每帧提交入口：`Surface::queueBuffer(ANativeWindowBuffer*, int)`。
const LEGACY_SYMBOL: &str = "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferi";
/// 同一入口带 `SurfaceQueueBufferOutput*` 的重载。
const LEGACY_OUTPUT_SYMBOL: &str =
    "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferiPNS_24SurfaceQueueBufferOutputE";
/// Android 17 起旧入口被改名为 `Surface::hook_queueBuffer(...)`，仍是每帧一次提交。
const ANDROID17_SYMBOL: &str =
    "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi";
/// `hook_queueBuffer` 的内部实现，作为最后的兜底。
const ANDROID17_INTERNAL_SYMBOL: &str =
    "_ZN7android7Surface19queueBufferInternalEP13ANativeWindowP19ANativeWindowBufferi";

const UPROBE_LIB: &str = "/system/lib64/libgui.so";

/// 按新旧顺序优先尝试的符号。
const UPROBE_SYMBOLS: [&str; 4] = [
    LEGACY_SYMBOL,
    LEGACY_OUTPUT_SYMBOL,
    ANDROID17_SYMBOL,
    ANDROID17_INTERNAL_SYMBOL,
];

/// 先按裸文件名交给 aya，由 `/proc/<pid>/maps` 解析进程实际加载的那一份
/// （覆盖 32 位进程与 APEX 重定向），失败再退回绝对路径。
const UPROBE_TARGETS: [&str; 2] = ["libgui.so", UPROBE_LIB];

pub struct UprobeHandler {
    bpf: Ebpf,
}

impl Drop for UprobeHandler {
    fn drop(&mut self) {
        if let Ok(program) = self.get_program() {
            let _ = program.unload();
        }
    }
}

impl UprobeHandler {
    pub fn attach_app(pid: i32) -> Result<Self> {
        let mut bpf = load_bpf()?;

        let program: &mut UProbe = bpf
            .program_mut(PROGRAM_NAME)
            .ok_or_else(|| AnalyzerError::ProgramNotFound(PROGRAM_NAME.to_owned()))?
            .try_into()?;
        program.load()?;
        let pid = NonZeroU32::new(u32::try_from(pid).map_err(|_| AnalyzerError::AppNotFound)?)
            .ok_or(AnalyzerError::AppNotFound)?;

        // 逐个「符号 × 目标路径」尝试，全部失败时把完整原因带回调用方，
        // 否则 aya 的 Display 只会给出 "error resolving symbol"。
        let mut failures = Vec::new();
        for symbol in UPROBE_SYMBOLS {
            for target in UPROBE_TARGETS {
                match program.attach([symbol], target, UProbeScope::OneProcess(pid)) {
                    Ok(_) => return Ok(Self { bpf }),
                    Err(e) => failures.push(format!("{symbol} @ {target}: {e:?}")),
                }
            }
        }

        Err(AnalyzerError::AttachFailed(failures.join("; ")))
    }

    pub fn ring(&mut self) -> Result<RingBuf<&mut MapData>> {
        let ring: RingBuf<&mut MapData> = RingBuf::try_from(
            self.bpf
                .map_mut(RING_BUF_MAP)
                .ok_or_else(|| AnalyzerError::MapNotFound(RING_BUF_MAP.to_owned()))?,
        )?;
        Ok(ring)
    }

    fn get_program(&mut self) -> Result<&mut UProbe> {
        let program: &mut UProbe = self
            .bpf
            .program_mut(PROGRAM_NAME)
            .ok_or_else(|| AnalyzerError::ProgramNotFound(PROGRAM_NAME.to_owned()))?
            .try_into()?;
        Ok(program)
    }
}
