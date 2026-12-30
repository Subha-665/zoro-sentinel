# ZORO SENTINEL — Database Backup & Restore Guide

## 1. Development SQLite Backup
Keep backups outside the Git repository and restrict file permissions:
```powershell
Copy-Item backend\zoro_sentinel.db ..\backups\zoro_sentinel_$(Get-Date -Format 'yyyyMMdd_HHmm').db
```

## 2. Production PostgreSQL Backup (`pg_dump`)
```bash
pg_dump --format=custom --no-owner --file="zoro_sentinel_$(date +%Y%m%d_%H%M).dump" "$DATABASE_URL"
```
Inside Docker Compose:
```bash
docker compose exec -T postgres pg_dump -U zoro -d zoro_sentinel -Fc > zoro_sentinel_backup.dump
```

## 3. PostgreSQL Restore (`pg_restore`)
Always test restores into a **disposable** database first:
```bash
createdb -U zoro zoro_restore_test
pg_restore --no-owner --clean --if-exists -U zoro -d zoro_restore_test zoro_sentinel_backup.dump
```

## 4. Model Reproducibility & Retention
- Model artifacts are regenerated deterministically via:
  ```bash
  python -m app.cli.generate_dataset --samples 12000 --seed 42
  python -m app.cli.train_model
  python -m app.cli.evaluate_model
  ```
- Pin the verified SHA-256 digest from `backend/ml_artifacts/model.sha256` into `EXPECTED_MODEL_SHA256`.
- Purge expired login telemetry safely:
  ```bash
  python -m app.cli.purge_telemetry --days 90 --dry-run
  python -m app.cli.purge_telemetry --days 90
  ```
