# Reference CPU profiles

Reference profiles for AMD EPYC CPUs on x86-64 with KVM.

| Profile | Reference CPU | RDSEED |
| --- | --- | --- |
| [milan.json](milan.json) | EPYC 7D13 (Milan) | Exposed |
| [milan-x-rdseed.json](milan-x-rdseed.json) | EPYC 7D13 (Milan) | Disabled |
| [bergamo.json](bergamo.json) | EPYC 9D64 (Bergamo) | Exposed |
| [bergamo-x-rdseed.json](bergamo-x-rdseed.json) | EPYC 9D64 (Bergamo) | Disabled |
| [turin.json](turin.json) | EPYC 9D25 (Turin) | Disabled |

The `-x-rdseed` variants clear RDSEED in CPUID leaf `0x7`, subleaf `0`,
EBX bit `18`. All other CPUID and MSR data matches the corresponding base
profile. Use these variants for migration from Milan or Bergamo to Turin
hosts that do not expose RDSEED.

Select a profile with:

```shell
--cpus boot=2,profile=path:resources/cpu_profiles/milan-x-rdseed.json
```

Keep the profile file available and unchanged for reboot and restore. For
migration, provide the same contents at the configured path on the destination.

See [CPU profile documentation](../../docs/cpu.md#profile) for the file format
and host compatibility checks.
