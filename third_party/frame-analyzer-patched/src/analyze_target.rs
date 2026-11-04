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
use std::{collections::VecDeque, ptr, time::Duration};

use frame_analyzer_ebpf_common::FrameSignal;

use crate::uprobe::UprobeHandler;

/// 相邻两次提交短于该阈值就认为是同一帧内的重复提交，不算一帧。
///
/// 实测同帧第二次提交的间隔中位约 0.46ms，但尾部会越过 1ms（抓到过 1.07ms 的样本
/// 被误当成真实帧），因此取 2ms 留出余量。该值必须远小于最高刷新率的帧间隔
/// （120Hz 为 8.33ms），否则真实帧会被吞掉。
const MIN_FRAME_NS: u64 = 2_000_000;
const MAX_FRAME_NS: u64 = 200_000_000;

pub struct AnalyzeTarget {
    pub uprobe: UprobeHandler,
    last_ktime_ns: Option<u64>,
    frametimes: VecDeque<Duration>,
}

impl AnalyzeTarget {
    pub fn new(uprobe: UprobeHandler) -> Self {
        Self {
            uprobe,
            last_ktime_ns: None,
            frametimes: VecDeque::with_capacity(144),
        }
    }

    pub fn update(&mut self) -> Option<Duration> {
        // ring buffer 取不到（map 丢失或类型不符）时视为本轮没有帧数据。
        // 这里刻意不 panic：本函数在调度线程里每轮调用，崩溃会带走整个分析线程。
        let mut ring = self.uprobe.ring().ok()?;
        let item = ring.next()?;
        let event = unsafe { trans(&item) };

        // 同一帧内可能不止一次提交（例如游戏主 surface 与 SDK 覆盖层各提交一次，
        // 间隔通常不足 1ms），这类事件的间隔会被下面的区间过滤掉。过滤掉时必须返回
        // None，否则调用方会把上一帧的帧时间当成新的一帧重复上报，使统计窗口与
        // 真实时间脱钩。返回 None 只表示「这条事件不是一帧」，由调用方继续取下一个。
        let mut frametime = None;
        if let Some(last_ns) = self.last_ktime_ns {
            let frametime_ns = event.ktime_ns.saturating_sub(last_ns);
            if (MIN_FRAME_NS..=MAX_FRAME_NS).contains(&frametime_ns) {
                if self.frametimes.len() >= 144 {
                    self.frametimes.pop_back();
                }
                let d = Duration::from_nanos(frametime_ns);
                self.frametimes.push_front(d);
                frametime = Some(d);
            }
        }
        self.last_ktime_ns = Some(event.ktime_ns);

        frametime
    }
}

const unsafe fn trans(buf: &[u8]) -> FrameSignal {
    unsafe { ptr::read_unaligned(buf.as_ptr().cast::<FrameSignal>()) }
}
