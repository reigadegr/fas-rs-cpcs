// Copyright 2024-2025, shadow3, shadow3aaa
//
// This file is part of fas-rs.
//
// fas-rs is free software: you can redistribute it and/or modify it under
// the terms of the GNU General Public License as published by the Free
// Software Foundation, either version 3 of the License, or (at your option)
// any later version.
//
// fas-rs is distributed in the hope that it will be useful, but WITHOUT ANY
// WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
// FOR A PARTICULAR PURPOSE. See the GNU General Public License for more
// details.
//
// You should have received a copy of the GNU General Public License along
// with fas-rs. If not, see <https://www.gnu.org/licenses/>.

use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(debug_assertions)]
use log::debug;
use log::warn;
use parking_lot::Mutex;

use crate::cpu_common::{
    EXTRA_POLICY_MAP, IGNORE_MAP,
    extra_policy::{AbsRangeBound, ExtraPolicy, RelRangeBound},
};

static WARNING_FLAG: AtomicBool = AtomicBool::new(false);

/// 取出某个 policy 的约束槽位。
///
/// `EXTRA_POLICY_MAP` 在 [`crate::cpu_common::Controller::new`] 中初始化；取不到说明
/// 初始化未完成，或者插件传入了当前设备上不存在的 policy。这些函数由 Lua 回调
/// 直接调用，出错时记录告警并跳过，比 panic 掉整个守护进程更合适。
fn extra_policy_slot(policy: i32) -> Option<&'static Mutex<ExtraPolicy>> {
    EXTRA_POLICY_MAP.get()?.get(&policy)
}

pub fn remove_extra_policy(policy: i32) {
    let Some(slot) = extra_policy_slot(policy) else {
        warn!("Policy {policy} not found, cannot remove extra policy");
        return;
    };
    *slot.lock() = ExtraPolicy::None;
}

pub fn set_extra_policy_abs(policy: i32, min: Option<isize>, max: Option<isize>) {
    let extra_policy = if min.is_none() && max.is_none() {
        ExtraPolicy::None
    } else {
        ExtraPolicy::AbsRangeBound(AbsRangeBound { min, max })
    };

    let Some(slot) = extra_policy_slot(policy) else {
        warn!("Policy {policy} not found, cannot set absolute range bound");
        return;
    };
    *slot.lock() = extra_policy;

    #[cfg(debug_assertions)]
    debug!("EXTRA_POLICY_MAP: {:?}", EXTRA_POLICY_MAP.get());
}

pub fn set_extra_policy_rel(
    policy: i32,
    target_policy: i32,
    min: Option<isize>,
    max: Option<isize>,
) {
    let extra_policy = if min.is_none() && max.is_none() {
        ExtraPolicy::None
    } else {
        ExtraPolicy::RelRangeBound(RelRangeBound {
            min,
            max,
            rel_to: target_policy,
        })
    };

    let Some(slot) = extra_policy_slot(policy) else {
        warn!("Policy {policy} not found, cannot set relative range bound");
        return;
    };
    *slot.lock() = extra_policy;

    #[cfg(debug_assertions)]
    debug!("EXTRA_POLICY_MAP: {:?}", EXTRA_POLICY_MAP.get());
}

pub fn set_policy_freq_offset(_: i32, _: isize) {
    if !WARNING_FLAG.load(Ordering::Acquire) {
        warn!(
            "The API set_policy_freq_offset was removed in v4.2.0. If you see this warning, it means an outdated plugin is trying to use it. The warning will only appear once."
        );
        WARNING_FLAG.store(true, Ordering::Release);
    }
}

pub fn set_ignore_policy(policy: i32, val: bool) {
    let Some(flag) = IGNORE_MAP.get().and_then(|map| map.get(&policy)) else {
        warn!("Policy {policy} not found, cannot set ignore flag");
        return;
    };
    flag.store(val, Ordering::Release);
}
