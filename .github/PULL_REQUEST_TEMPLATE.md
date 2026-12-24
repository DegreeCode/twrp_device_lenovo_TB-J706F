## Summary

<!-- Briefly describe what this pull request changes and why. -->

Closes #

## Type of Change

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] Feature / enhancement
- [ ] Security or partition-protection hardening
- [ ] Tests, tooling, or documentation only

## Verification

<!-- Check all verifications you ran and include key output or notes below. -->

- [ ] `python3 -m unittest discover -v tests` passed
- [ ] `python3 verify_source.py --version v1.0 ...` passed (if build/recovery/patch changed)
- [ ] `python3 tools/audit_security_hal.py ...` reported `"unresolved": []` (if security/HAL stack changed)
- [ ] Tested on live `TB-J706F` via temporary `fastboot boot` RAM boot (describe results below)

```text
# Optional: paste concise test / verification output here
```

## Safety & Compliance Checklist

- [ ] All **19 permanent protected partitions** (`persist`, `ssd`, `keystore`, `frp`, `fpinfo`, `lenovocust`, `lenovoraw`, `cdt`, `ddr`, `devinfo`, `dip`, `spunvm`, `limits`, `uefivarstore`, `secdata`, `modemst1`, `modemst2`, `fsg`, `fsc`) remain unconditionally locked read-only (`BLKROSET=1`) and blocked from wipe/format/flash.
- [ ] No proprietary Lenovo/Qualcomm binaries (`prebuilt/`, `.img`, `.bin`, `.so`, `.dtb`, `.dtbo`) or device-unique secrets/serials are included.
- [ ] `patches/super-size.patch` was regenerated cleanly (if `bootable/recovery` files were modified).
- [ ] Documentation (`README.md`, `TODO.md`) updated if behavior or limitations changed.
