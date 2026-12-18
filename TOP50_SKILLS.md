# Top 50 GitHub antivirus / malware-hunting skills — and what we implemented

Researched from open-source projects (ClamAV, YARA/YARA-X, Linux Malware Detect,
LTS Lightweight Threat Scanner, YARA-Rules community sets). ✅ = implemented here
(stdlib), ◐ = partial/simplified, ⏳ = roadmap (needs engine/native deps).

## Signatures & databases
1. ✅ MD5 hash signatures (.hdb) 2. ✅ SHA-1/SHA-256 hash signatures (.hsb)
3. ✅ Byte-pattern signatures (.ndb literal hex) 4. ◐ Logical signatures (.ldb, via rules)
5. ✅ CVD container parsing 6. ✅ CVD MD5 checksum verification
7. ✅ FreshClam-style update from database.clamav.net 8. ✅ DB age check / update-on-open
9. ✅ Atomic DB replace + offline fallback 10. ⏳ CDIFF incremental updates
11. ⏳ Bytecode signatures (.cbc) 12. ⏳ Phishing URL/email sigs (.pdb/.wdb)
13. ⏳ False-positive allowlists (.fp/.ign2) 14. ⏳ MalwareBazaar hash feed (needs API key)

## Pattern rules (YARA-like)
15. ✅ Multi-string rules with thresholds 16. ✅ Regex strings 17. ✅ Severity levels
18. ⏳ Full YARA modules/conditions 19. ⏳ Compiled rule sets (YARA-Forge)
20. ✅ EICAR test detection 21. ✅ PowerShell download-cradle rule
22. ✅ Credential-dumping rule 23. ✅ Ransomware-note rule 24. ✅ Macro auto-open rule
25. ✅ Reverse-shell rule 26. ✅ Anti-debug/VM rule

## Heuristics
27. ✅ Shannon entropy (packed detection) 28. ✅ PE header parsing
29. ✅ Writable+executable sections 30. ✅ PE overlay detection
31. ✅ Malformed/masquerade MZ 32. ✅ Double-extension masquerade
33. ✅ RTLO filename spoof 34. ✅ Executable-in-Temp/Downloads/AppData
35. ✅ Startup/autorun location check 36. ✅ Hidden executable names
37. ⏳ Authenticode signature verification 38. ⏳ Import-table anomaly scoring
39. ⏳ String-length obfuscation stats (LMD-style) 40. ⏳ Archive recursion (ZIP/Office)

## Response & operations
41. ✅ Quarantine (never auto-delete) 42. ✅ Quarantine metadata + restore
43. ✅ Restore point before cleanup 44. ✅ JSON reporting
45. ✅ Checkbox GUI, confirm-before-erase 46. ⏳ Real-time/inotify monitoring
47. ⏳ Process/memory scanning 48. ⏳ Registry persistence audit (Run keys, services, tasks)
49. ⏳ Hosts-file / DNS hijack check 50. ⏳ CISA KEV vulnerability audit
