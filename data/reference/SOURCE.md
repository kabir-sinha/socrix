# Reference data: source

## attack_ref_v20_1.json

| Item | Value |
|---|---|
| Content | MITRE ATT&CK Enterprise v20.1: 15 tactics, 706 techniques and sub-techniques, 106 data components |
| Source | Official STIX 2.1 bundle `enterprise-attack/enterprise-attack-20.1.json` in [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) |
| Tag | `v20.1` |
| Tag commit | `f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7` |
| Bundle SHA-256 | `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` |
| Retrieved | 2026-12-08 |
| Derived file SHA-256 | `30e0a9f03b29a2f26dd25f120ffc21180b41e54a716f8ea0aea421c8d2a19a8f` |
| Built by | `scripts/build_attack_ref.py`, which refuses a bundle whose SHA-256 differs |
| Terms | [MITRE ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) |

To rebuild, download the bundle from the tag commit:

```bash
curl -L -o enterprise-attack-20.1.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7/enterprise-attack/enterprise-attack-20.1.json
python scripts/build_attack_ref.py enterprise-attack-20.1.json
```

© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. See [NOTICE](../../NOTICE).
