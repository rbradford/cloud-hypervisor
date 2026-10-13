// Copyright © 2026 Meta Platforms, Inc. and affiliates.
//
// SPDX-License-Identifier: Apache-2.0

use hypervisor::arch::x86::{AmxGuestSupportError, CpuIdEntry, MsrEntry};
use hypervisor::{Hypervisor, HypervisorError};

use super::cpuid_adjustments::{CpuidOutputRegisterAdjustments, CpuidParameters, CpuidProfileData};
use super::msr_adjustments::{FeatureMsrAdjustment, MsrProfileData, RegisterAddress};
use super::{CpuProfile, check_cpu_profile_support};
use crate::x86_64::{CpuidConfig, CpuidReg, Error, generate_common_cpuid, get_host_cpu_phys_bits};

impl CpuProfile {
    /// Capture the host's virtualizable CPU as a profile.
    ///
    /// Enable AMX guest state when supported before querying CPUID. VM-specific
    /// settings are applied again when the profile is used to configure a VM.
    pub fn generate(hypervisor: &dyn Hypervisor) -> crate::Result<Self> {
        check_cpu_profile_support(hypervisor.hypervisor_type())?;

        let amx = match hypervisor.enable_amx_state_components() {
            Ok(()) => true,
            Err(HypervisorError::CouldNotEnableAmxStateComponents(
                AmxGuestSupportError::VendorDoesNotSupportAmx
                | AmxGuestSupportError::AmxNotSupported { .. }
                | AmxGuestSupportError::InvalidAmxTileFeatureCheck { .. },
            )) => false,
            Err(error) => return Err(Error::CpuProfileAmx(error).into()),
        };

        let cpuid = generate_common_cpuid(
            hypervisor,
            &CpuidConfig {
                phys_bits: get_host_cpu_phys_bits(hypervisor),
                kvm_hyperv: false,
                kvm_hint_realtime: false,
                amx,
                nested: false,
                cpuid_overrides: Box::new([]),
            },
            None,
        )?;
        let feature_msrs = hypervisor
            .get_feature_msrs()
            .map_err(Error::CpuProfileFeatureMsrs)?;
        let msr_index_list = hypervisor
            .get_msr_index_list()
            .map_err(Error::CpuProfileMsrIndexList)?;

        Ok(Self::from_host_data(cpuid, feature_msrs, msr_index_list))
    }

    fn from_host_data(
        mut cpuid: Vec<CpuIdEntry>,
        mut feature_msrs: Vec<MsrEntry>,
        msr_index_list: Vec<u32>,
    ) -> Self {
        cpuid.sort_by_key(|entry| (entry.function, entry.index));
        feature_msrs.sort_by_key(|entry| entry.index);

        // Pin capabilities, but leave per-CPU identifiers to vCPU setup.
        let adjustments = cpuid
            .into_iter()
            .flat_map(|entry| {
                [
                    (CpuidReg::EAX, entry.eax),
                    (CpuidReg::EBX, entry.ebx),
                    (CpuidReg::ECX, entry.ecx),
                    (CpuidReg::EDX, entry.edx),
                ]
                .into_iter()
                .map(move |(register, replacements)| {
                    let mask = match (entry.function, register) {
                        (0x1, CpuidReg::EBX) => 0xff00_0000,
                        (0xb | 0x1f, CpuidReg::EDX) | (0x8000_001e, CpuidReg::EAX) => u32::MAX,
                        (0x8000_001e, CpuidReg::EBX | CpuidReg::ECX) => 0xff,
                        _ => 0,
                    };
                    (
                        CpuidParameters {
                            leaf: entry.function,
                            sub_leaf: entry.index..=entry.index,
                            register,
                        },
                        CpuidOutputRegisterAdjustments {
                            mask,
                            replacements: replacements & !mask,
                        },
                    )
                })
            })
            .collect();

        let mut required_msrs: Vec<u32> = msr_index_list
            .into_iter()
            .chain(feature_msrs.iter().map(|entry| entry.index))
            .collect();
        required_msrs.sort_unstable();
        required_msrs.dedup();

        Self {
            cpuid: CpuidProfileData { adjustments },
            msr: MsrProfileData {
                adjustments: feature_msrs
                    .into_iter()
                    .map(|entry| {
                        (
                            RegisterAddress(entry.index),
                            FeatureMsrAdjustment {
                                mask: 0,
                                replacements: entry.data,
                            },
                        )
                    })
                    .collect(),
                required_msrs: required_msrs.into_iter().map(RegisterAddress).collect(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use hypervisor::CpuVendor;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;

    fn host_data() -> (Vec<CpuIdEntry>, Vec<MsrEntry>, Vec<u32>) {
        (
            vec![
                CpuIdEntry {
                    function: 1,
                    ecx: 0x1234,
                    edx: 0x5678,
                    ..Default::default()
                },
                CpuIdEntry {
                    function: 7,
                    index: 1,
                    eax: 0x1234,
                    ..Default::default()
                },
            ],
            vec![
                MsrEntry {
                    index: 0x8b,
                    data: 0x1234_0000_0000,
                },
                MsrEntry {
                    index: 0x10a,
                    data: 0x10,
                },
            ],
            vec![0x174, 0x10a, 0x174],
        )
    }

    #[test]
    fn test_generated_profile_application() {
        let (cpuid, feature_msrs, msr_index_list) = host_data();
        let data = CpuProfile::from_host_data(cpuid.clone(), feature_msrs.clone(), msr_index_list);
        let profile = {
            let file = TempFile::new().unwrap();
            serde_json::to_writer_pretty(file.as_file(), &data).unwrap();
            CpuProfile::from_file(file.as_path()).unwrap()
        };

        let mut destination_cpuid = cpuid.clone();
        for entry in &mut destination_cpuid {
            entry.eax = u32::MAX;
            entry.ebx = u32::MAX;
            entry.ecx = u32::MAX;
            entry.edx = u32::MAX;
        }
        destination_cpuid.push(CpuIdEntry {
            function: 0x8000_0001,
            eax: u32::MAX,
            ..Default::default()
        });
        let adjusted = profile
            .adjust_cpuid(destination_cpuid, false, CpuVendor::Intel)
            .unwrap();
        let mut expected_cpuid = cpuid.clone();
        expected_cpuid[0].ebx = 0xff00_0000;
        assert_eq!(&adjusted[..cpuid.len()], expected_cpuid);
        assert_eq!(adjusted.last().unwrap().eax, 0);

        let mut destination_msrs = feature_msrs.clone();
        for entry in &mut destination_msrs {
            entry.data = u64::MAX;
        }
        let updates = profile
            .required_msr_updates(&destination_msrs, &[0x174, 0x10a, 0x175], false, false)
            .unwrap();
        assert_eq!(updates.feature_msrs, feature_msrs);
        assert_eq!(updates.snapshottable_msr_indices, vec![0x8b, 0x10a, 0x174]);

        profile
            .adjust_cpuid(vec![], false, CpuVendor::Intel)
            .unwrap_err();
        profile
            .required_msr_updates(&destination_msrs, &[0x10a], false, false)
            .unwrap_err();
    }

    #[test]
    fn test_generated_profile_ordering() {
        let (mut cpuid, mut feature_msrs, mut msr_index_list) = host_data();
        let data =
            CpuProfile::from_host_data(cpuid.clone(), feature_msrs.clone(), msr_index_list.clone());
        cpuid.reverse();
        feature_msrs.reverse();
        msr_index_list.reverse();
        let reordered = CpuProfile::from_host_data(cpuid, feature_msrs, msr_index_list);
        assert_eq!(
            serde_json::to_string_pretty(&data).unwrap(),
            serde_json::to_string_pretty(&reordered).unwrap()
        );
    }

    #[test]
    fn test_generated_profile_ignores_host_cpu_ids() {
        let cpuid = vec![
            CpuIdEntry {
                function: 1,
                ebx: 0x1260_0800,
                ..Default::default()
            },
            CpuIdEntry {
                function: 0xb,
                index: 1,
                edx: 0x12,
                ..Default::default()
            },
            CpuIdEntry {
                function: 0x1f,
                index: 2,
                edx: 0x12,
                ..Default::default()
            },
            CpuIdEntry {
                function: 0x8000_001e,
                eax: 0x12,
                ebx: 0x312,
                ecx: 0x212,
                ..Default::default()
            },
        ];
        let data = CpuProfile::from_host_data(cpuid.clone(), vec![], vec![]);
        let mut other_cpu = cpuid;
        other_cpu[0].ebx = 0x3760_0800;
        other_cpu[1].edx = 0x37;
        other_cpu[2].edx = 0x37;
        other_cpu[3].eax = 0x37;
        other_cpu[3].ebx = 0x337;
        other_cpu[3].ecx = 0x237;
        assert_eq!(
            data,
            CpuProfile::from_host_data(other_cpu.clone(), vec![], vec![])
        );
        assert_eq!(
            data.adjust_cpuid(other_cpu.clone(), false, CpuVendor::AMD)
                .unwrap(),
            other_cpu
        );
    }
}
