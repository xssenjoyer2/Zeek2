# Zeek IDS — ML + Rule-Based (demo repo)

Bu repo, üretimdeki `mlprep` dizinine dokunmadan hazırlanmış gösterim amaçlı bir kopyadır.
- **bin/**: Python betikleri
- **data/**: Küçük eğitim/test setleri ve tek bir örnek çıktı
- **rules/**: Kural setleri
- **models/**: Gösterim için gerekli çekirdek modeller
- **config/**: Eşikler ve policy
- **logs/**: Örnek Zeek logları

## Hızlı Başlangıç
python3 bin/ml_healthcheck.py
python3 bin/stream_scorer_v2.py data/test_feats_v2.csv data/stream_scored.csv \
  --rules-dir rules --thresholds config/thresholds_adaptive_iforest.json --policy config/policy.json
