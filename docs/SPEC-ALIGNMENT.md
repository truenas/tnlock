# tnlock: alignment with MS-FSA, MS-SMB2 and RFC 8881

<!-- SPDX-License-Identifier: LGPL-3.0-or-later -->

Each rule of SPEC.md and the protocol sections it follows. "extension"
marks a rule with no protocol counterpart, such as the process model. A
rule that still deviates says so, and docs/GAPS.md says how. "FSA" is
MS-FSA, "SMB2" is MS-SMB2, and "RFC" is RFC 8881 unless another is
named. MS-FSA section numbers are those of its current edition.

S1 Processes and contexts

| Rule | Protocol sections | Verdict |
|---|---|---|
| S1.1 | none | extension |
| S1.2 | none | extension |
| S1.3 | none | extension |
| S1.4 | FSA 2.1.1.6 (Open); SMB2 3.3.1.10 (Open.LocalOpen); RFC 8.2 | extension |
| S1.5 | SMB2 3.3.7.1, 3.3.4.17; FSA 2.1.5.5 | matches |
| S1.6 | RFC 8.4.1 (by analogy) | extension |
| S1.7 | none | extension |

S2 Files

| Rule | Protocol sections | Verdict |
|---|---|---|
| S2.1 | FSA 2.1.1.3, 2.1.1.4, 2.1.1.5 | matches |
| S2.2 | SMB2 3.3.1.12 (Lease.Held); RFC 10.4 | matches |

S3 Opens and share modes

| Rule | Protocol sections | Verdict |
|---|---|---|
| S3.0 | SMB2 2.2.13; RFC 9.7, 18.16.3, 18.25.4; POSIX-FSA 2.1.1.3 | matches |
| S3.1 | FSA 2.1.5.1.2, 2.1.5.1.2.2; SMB2 2.2.13.1.1; RFC 9.7, 18.30.3 | matches |
| S3.2 | FSA 2.1.5.1.2.1, 2.1.5.1.2.2; RFC 9.7, 18.16.3 | matches |
| S3.3 | FSA 2.1.1.3, 2.1.4.12 (OPEN), 2.1.5.5 phase 3, 2.1.5.18.1 | deviates (GAPS.md) |
| S3.4 | FSA 2.1.5.1, 2.1.5.1.2, 2.1.5.1.2.1, 2.1.5.1.2.2, 2.1.4.12; SMB2 3.3.1.4, 3.3.4.6, 3.3.4.7, 3.3.5.9; RFC 10.4, 18.16.4 | deviates (GAPS.md) |
| S3.5 | FSA 2.1.1.4, 2.1.5.5 phases 1, 2, 3, 9; SMB2 3.3.4.17; RFC 10.9.2, 18.25.4; POSIX-FSA 2.1.4.2 | deviates (GAPS.md) |
| S3.6 | RFC 9.7, 9.9, 18.18.3 | matches |
| S3.7 | RFC 8.2.3, 9.1.2, 10.4.1, 18.22.4, 18.32.4 | matches |
| S3.8 | FSA 2.1.5.1.1; RFC 9 | deviates (GAPS.md) |
| S3.9 | FSA 2.1.4.2, 2.1.5.15.12, note 186; SMB2 3.3.1.4, 3.3.4.7, 3.3.5.9; RFC 10.4.4; POSIX-FSA 2.1.3.1 | deviates (GAPS.md) |

S4 Caching grants

| Rule | Protocol sections | Verdict |
|---|---|---|
| S4.1 | SMB2 3.3.1.4 (ClientLeaseId), 3.3.1.11, 3.3.5.9.8; FSA 2.1.4.12.2; RFC 10.2 | matches |
| S4.2 | SMB2 3.3.1.12, 2.2.13.2.8; FSA 2.1.5.18 | matches |
| S4.3 | FSA 2.1.4.12; SMB2 3.3.1.4, 3.3.4.7; RFC 18.16.4, 10.4.4 | matches |
| S4.4 | SMB2 3.3.5.9, 3.3.5.9.8, 3.3.5.9.11, 3.3.1.4, 3.3.4.7; FSA 2.1.4.13, 2.1.5.18, 2.1.5.18.1, 2.1.5.18.2; RFC 10.4, 18.16.3 | deviates (GAPS.md) |
| S4.5 | SMB2 3.3.5.22.2, 3.3.4.7 (<249>); FSA 2.1.5.19, 2.1.5.15.3 | deviates (GAPS.md) |
| S4.6 | SMB2 3.3.6.5, 3.3.6.1, <247>, <248>; RFC 10.2, 10.4.5 | matches |
| S4.7 | FSA 2.1.4.12 (WRITE, BreakToNone), 2.1.4.12.2; SMB2 3.3.1.4, 3.3.4.7; RFC 18.32.4 | matches |
| S4.8 | FSA 2.1.4.12 (CLOSE); SMB2 3.3.4.17; RFC 10.4, 10.4.4 | matches |
| S4.9 | FSA 2.1.4.12 (AcknowledgeRequired, NeedToWait), 2.1.5.19, 2.1.5.20; SMB2 3.3.1.4, 3.3.5.16, 3.3.7.1; RFC 10.2 | matches |
| S4.10 | RFC 18.6, 18.16.3, 10.4.4; SMB2 3.3.1.4 | matches |
| S4.11 | FSA 2.1.4.12, 2.1.4.12.1, 2.1.5.20; RFC 18.9.4, 18.30.4 | matches |
| S4.12 | SMB2 3.3.1.4; FSA 2.1.4.12 note 42, 2.1.4.12.2; RFC 10.9.2 | matches |
| S4.13 | RFC 10.4, 10.9.2, 18.39, 18.39.3 | matches |

S5 Delete pending

| Rule | Protocol sections | Verdict |
|---|---|---|
| S5.1 | FSA 2.1.5.15.3, 2.1.4.12 (FileDispositionInformation); POSIX-FSA 2.1.4.2 | matches; delete by name is an SMB server's (ARCHITECTURE.SMB.md section 3) |
| S5.2 | FSA 2.1.5.15.3; POSIX-FSA 2.1.4.2 | matches |
| S5.3 | FSA 2.1.1.4, 2.1.1.5, 2.1.5.1 (path walk); SMB2 3.3.5.9.7 | deviates (GAPS.md) |

S6 Durable opens and orphans

| Rule | Protocol sections | Verdict |
|---|---|---|
| S6.1 | SMB2 3.3.5.9 (DurableFileId), 3.3.5.9.10 (CreateGuid) | extension |
| S6.2 | SMB2 3.3.5.6, 3.3.7.1, 3.3.4.7, 3.3.6.2, 3.3.6.5 | matches |
| S6.3 | SMB2 3.3.4.6, 3.3.4.7, 3.3.4.17, 3.3.5.9.7, 3.3.6.2, 3.3.6.5; FSA 2.1.5.1.2, 2.1.5.5 phase 1, 2.1.5.18.1 | deviates (GAPS.md) |
| S6.4 | SMB2 3.3.4.7, 3.3.5.9.7, 3.3.5.9.12 | matches; unclear |
| S6.5 | none | extension |
| S6.6 | RFC 8.4.3 | matches |
| S6.7 | RFC 8.4.2.1 | matches; not after a reboot (GAPS.md) |
| S6.8 | RFC 8.4.2.1, 10.2.1 | matches |

S7 Byte-range locks

| Rule | Protocol sections | Verdict |
|---|---|---|
| S7.1 | FSA 2.1.1.7 (OwnerOpen, LockKey); SMB2 3.3.5.14.2; RFC 9.1.1 | matches |
| S7.2 | FSA 2.1.4.10, 2.1.5.8; RFC 18.10.3 | matches |
| S7.3 | FSA 2.1.4.10; RFC 9.3, 9.5 | matches |
| S7.4 | FSA 2.1.5.9; SMB2 2.2.26.1 | matches |
| S7.5 | RFC 9.2, 9.3, 9.5, 18.10.4, 18.12.4 | matches |
| S7.6 | FSA 2.1.4.12 (BreakToNone), 2.1.5.8, 2.1.5.20; SMB2 3.3.5.14.2, 3.3.5.16; RFC 9.6, 18.10.4 | matches |
| S7.7 | RFC 18.10.2, 18.11 | matches |
| S7.8 | FSA 2.1.4.10, 2.1.5.3, 2.1.5.4; SMB2 2.2.26.1; RFC 9.1.2; POSIX-FSA 2.1.3.2, 2.1.4.4 | matches |
| S7.9 | none | extension |
| S7.10 | FSA 2.1.5.5 phase 9; RFC 9.8 | matches |

S8 Records, S9 Events, S10 Life cycle, S11 Listings and stats

| Rule | Protocol sections | Verdict |
|---|---|---|
| S8.1 to S8.4 | none | extension |
| S9.1 to S9.4 | none | extension |
| S10.1 to S10.6 | none | extension |
| S10.7 | RFC 18.12.4, for an unlock refused past the cap | extension |
| S10.8, S10.9 | none | extension |
| S11.1 | FSA 2.1.5.15.12; SMB2 3.3.1.4, for the moves of paths | extension |
| S11.2 to S11.7 | none | extension |
