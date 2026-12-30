# ZORO SENTINEL — Isolated Security Simulation Laboratory Guide

## 1. Purpose
The admin-only `/admin/simulator` page (`AdminSimulatorPage.tsx`) is an educational defensive laboratory that runs **synthetic feature vectors** through the existing Isolation Forest (`isoforest-20261230075820`) and hybrid risk scoring engine (`60% ML / 40% rules`).

## 2. Strict Isolation Guarantees
- **Zero real authentication traffic:** Does not perform login requests, password guessing, or network calls.
- **Zero external targets:** Rejects arbitrary target URLs or external IP scanning.
- **Zero production pollution:** Simulation outputs are stored strictly in `simulation_runs` — never inserted into `login_events`, `anomaly_assessments`, `security_alerts`, or `notifications`.
- **Zero account mutations:** Never creates compromised sessions, disables users, or triggers account blocks.
- **Clear labeling:** Every scenario card, API payload (`badge: "SIMULATION"`), and UI result panel explicitly displays **SIMULATION**.

## 3. Included Scenarios (10)
1. `normal_baseline` — Normal Login Behaviour
2. `forgotten_password` — Forgotten Password Scenario
3. `repeated_failures` — Repeated Authentication Failures
4. `unrecognized_device` — Unrecognized Device
5. `unusual_hour` — Unusual Login Hour
6. `multiple_recent_devices` — Multiple Recent Devices
7. `abnormal_frequency` — Abnormal Authentication Frequency
8. `geo_inconsistency` — Hypothetical Geographical Inconsistency (London → Tokyo, separate Haversine advisory calculation)
9. `cold_start` — Cold-Start Account (`has_history=0`)
10. `legitimate_unusual` — Legitimate Unusual Behaviour (false-positive stress test illustrating the model's `18.89%` synthetic FPR)
