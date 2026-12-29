window.BENCHMARK_DATA = {
  "lastUpdate": 1798554183819,
  "repoUrl": "https://github.com/moov-io/signedxml",
  "entries": {
    "moov-io/signedxml": [
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "ba54914d8f2d9c31290d992e821370cf2570e0aa",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.7.1 (#146)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-01T15:03:15Z",
          "url": "https://github.com/moov-io/signedxml/commit/ba54914d8f2d9c31290d992e821370cf2570e0aa"
        },
        "date": 1791024944156,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5846,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "204031 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5846,
            "unit": "ns/op",
            "extra": "204031 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "204031 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "204031 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15657,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "76263 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15657,
            "unit": "ns/op",
            "extra": "76263 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "76263 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "76263 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 165004,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "6900 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 165004,
            "unit": "ns/op",
            "extra": "6900 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6900 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6900 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 92292,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "12999 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 92292,
            "unit": "ns/op",
            "extra": "12999 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "12999 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "12999 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 93714,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "12818 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 93714,
            "unit": "ns/op",
            "extra": "12818 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "12818 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "12818 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1105,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "970056 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1105,
            "unit": "ns/op",
            "extra": "970056 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "970056 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "970056 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1125,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "986876 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1125,
            "unit": "ns/op",
            "extra": "986876 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "986876 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "986876 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 929.2,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1287612 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 929.2,
            "unit": "ns/op",
            "extra": "1287612 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1287612 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1287612 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 99879,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "12024 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 99879,
            "unit": "ns/op",
            "extra": "12024 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12024 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12024 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 65607,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "18202 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 65607,
            "unit": "ns/op",
            "extra": "18202 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "18202 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "18202 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "ba54914d8f2d9c31290d992e821370cf2570e0aa",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.7.1 (#146)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-01T15:03:15Z",
          "url": "https://github.com/moov-io/signedxml/commit/ba54914d8f2d9c31290d992e821370cf2570e0aa"
        },
        "date": 1791113866510,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5785,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "177214 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5785,
            "unit": "ns/op",
            "extra": "177214 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "177214 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "177214 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14022,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "83784 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14022,
            "unit": "ns/op",
            "extra": "83784 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "83784 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "83784 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 183448,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "6440 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 183448,
            "unit": "ns/op",
            "extra": "6440 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6440 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6440 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 107732,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 107732,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 105867,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 105867,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1061,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "1134790 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1061,
            "unit": "ns/op",
            "extra": "1134790 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1134790 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1134790 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1090,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1090,
            "unit": "ns/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 948,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1262916 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 948,
            "unit": "ns/op",
            "extra": "1262916 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1262916 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1262916 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 111699,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 111699,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 71694,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "16704 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 71694,
            "unit": "ns/op",
            "extra": "16704 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16704 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16704 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "ba54914d8f2d9c31290d992e821370cf2570e0aa",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.7.1 (#146)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-01T15:03:15Z",
          "url": "https://github.com/moov-io/signedxml/commit/ba54914d8f2d9c31290d992e821370cf2570e0aa"
        },
        "date": 1791206118100,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3198,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "373975 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3198,
            "unit": "ns/op",
            "extra": "373975 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "373975 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "373975 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8654,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "136953 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8654,
            "unit": "ns/op",
            "extra": "136953 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "136953 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "136953 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 104624,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 104624,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 60086,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "19725 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 60086,
            "unit": "ns/op",
            "extra": "19725 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "19725 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "19725 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 59626,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "19743 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 59626,
            "unit": "ns/op",
            "extra": "19743 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "19743 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "19743 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 746.1,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "1634919 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 746.1,
            "unit": "ns/op",
            "extra": "1634919 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1634919 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1634919 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 767.7,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "1584856 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 767.7,
            "unit": "ns/op",
            "extra": "1584856 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1584856 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1584856 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 573.4,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "2109854 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 573.4,
            "unit": "ns/op",
            "extra": "2109854 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2109854 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2109854 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 64093,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "18604 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 64093,
            "unit": "ns/op",
            "extra": "18604 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "18604 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "18604 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 40460,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "29808 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 40460,
            "unit": "ns/op",
            "extra": "29808 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "29808 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "29808 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "ba54914d8f2d9c31290d992e821370cf2570e0aa",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.7.1 (#146)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-01T15:03:15Z",
          "url": "https://github.com/moov-io/signedxml/commit/ba54914d8f2d9c31290d992e821370cf2570e0aa"
        },
        "date": 1791290016839,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5618,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "213265 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5618,
            "unit": "ns/op",
            "extra": "213265 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "213265 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "213265 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14791,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "82662 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14791,
            "unit": "ns/op",
            "extra": "82662 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "82662 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "82662 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 151045,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "7741 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 151045,
            "unit": "ns/op",
            "extra": "7741 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7741 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7741 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 83408,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "14360 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 83408,
            "unit": "ns/op",
            "extra": "14360 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "14360 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "14360 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 84064,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "13969 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 84064,
            "unit": "ns/op",
            "extra": "13969 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13969 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13969 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1032,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1032,
            "unit": "ns/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1027,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1027,
            "unit": "ns/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 862.2,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1335403 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 862.2,
            "unit": "ns/op",
            "extra": "1335403 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1335403 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1335403 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 92154,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "13017 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 92154,
            "unit": "ns/op",
            "extra": "13017 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "13017 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "13017 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 60645,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "19528 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 60645,
            "unit": "ns/op",
            "extra": "19528 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19528 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19528 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "4375792cde72b682eff57b1ca1018f46a59b9db8",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.7.2 (#147)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-07T00:49:31Z",
          "url": "https://github.com/moov-io/signedxml/commit/4375792cde72b682eff57b1ca1018f46a59b9db8"
        },
        "date": 1791376008325,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5345,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "225486 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5345,
            "unit": "ns/op",
            "extra": "225486 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "225486 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "225486 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14028,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "85393 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14028,
            "unit": "ns/op",
            "extra": "85393 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "85393 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "85393 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 148541,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "8245 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 148541,
            "unit": "ns/op",
            "extra": "8245 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "8245 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "8245 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 82780,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "14460 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 82780,
            "unit": "ns/op",
            "extra": "14460 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "14460 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "14460 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 82379,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "13946 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 82379,
            "unit": "ns/op",
            "extra": "13946 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13946 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13946 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 985,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "1227766 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 985,
            "unit": "ns/op",
            "extra": "1227766 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1227766 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1227766 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1007,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "1203319 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1007,
            "unit": "ns/op",
            "extra": "1203319 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1203319 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1203319 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 844.3,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1404752 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 844.3,
            "unit": "ns/op",
            "extra": "1404752 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1404752 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1404752 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 90821,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "13494 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 90821,
            "unit": "ns/op",
            "extra": "13494 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "13494 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "13494 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 58051,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "20347 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 58051,
            "unit": "ns/op",
            "extra": "20347 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20347 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20347 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "4375792cde72b682eff57b1ca1018f46a59b9db8",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.7.2 (#147)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-07T00:49:31Z",
          "url": "https://github.com/moov-io/signedxml/commit/4375792cde72b682eff57b1ca1018f46a59b9db8"
        },
        "date": 1791462978115,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4720,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "242106 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4720,
            "unit": "ns/op",
            "extra": "242106 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "242106 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "242106 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 13279,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "91128 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 13279,
            "unit": "ns/op",
            "extra": "91128 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "91128 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "91128 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 161103,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "7246 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 161103,
            "unit": "ns/op",
            "extra": "7246 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7246 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7246 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90477,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "13252 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90477,
            "unit": "ns/op",
            "extra": "13252 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13252 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13252 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91302,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "12901 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91302,
            "unit": "ns/op",
            "extra": "12901 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "12901 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "12901 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 972.3,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "1233798 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 972.3,
            "unit": "ns/op",
            "extra": "1233798 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1233798 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1233798 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1003,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1003,
            "unit": "ns/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 727.4,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1685384 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 727.4,
            "unit": "ns/op",
            "extra": "1685384 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1685384 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1685384 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96023,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "12240 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96023,
            "unit": "ns/op",
            "extra": "12240 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12240 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12240 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59975,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "19934 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59975,
            "unit": "ns/op",
            "extra": "19934 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19934 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19934 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5b8109c4f283d1dd3a99f256f602c7b504582782",
          "message": "chore(deps): update all (#148)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-08T16:38:00Z",
          "url": "https://github.com/moov-io/signedxml/commit/5b8109c4f283d1dd3a99f256f602c7b504582782"
        },
        "date": 1791548641254,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5630,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "216314 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5630,
            "unit": "ns/op",
            "extra": "216314 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "216314 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "216314 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15402,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "77516 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15402,
            "unit": "ns/op",
            "extra": "77516 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "77516 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "77516 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 204922,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "5590 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 204922,
            "unit": "ns/op",
            "extra": "5590 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "5590 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "5590 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 117187,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 117187,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 118392,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "9987 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 118392,
            "unit": "ns/op",
            "extra": "9987 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "9987 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "9987 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1274,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "952765 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1274,
            "unit": "ns/op",
            "extra": "952765 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "952765 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "952765 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1272,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "933145 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1272,
            "unit": "ns/op",
            "extra": "933145 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "933145 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "933145 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 900.1,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1336598 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 900.1,
            "unit": "ns/op",
            "extra": "1336598 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1336598 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1336598 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 129136,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "9243 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 129136,
            "unit": "ns/op",
            "extra": "9243 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "9243 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "9243 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 77018,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "15276 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 77018,
            "unit": "ns/op",
            "extra": "15276 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "15276 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "15276 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e36c0731e4712c1deffcff17c648d1304477de82",
          "message": "fix(deps): update module golang.org/x/crypto to v0.58.0 (#149)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-09T19:40:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/e36c0731e4712c1deffcff17c648d1304477de82"
        },
        "date": 1791632579299,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3074,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "395847 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3074,
            "unit": "ns/op",
            "extra": "395847 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "395847 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "395847 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8701,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "143934 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8701,
            "unit": "ns/op",
            "extra": "143934 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "143934 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "143934 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 102510,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 102510,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 58992,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "20337 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 58992,
            "unit": "ns/op",
            "extra": "20337 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "20337 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "20337 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 60546,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "20037 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 60546,
            "unit": "ns/op",
            "extra": "20037 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "20037 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "20037 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 754,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "1596266 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 754,
            "unit": "ns/op",
            "extra": "1596266 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1596266 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1596266 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 752.9,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "1589428 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 752.9,
            "unit": "ns/op",
            "extra": "1589428 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1589428 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1589428 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 569,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "2115487 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 569,
            "unit": "ns/op",
            "extra": "2115487 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2115487 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2115487 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 63029,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "18220 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 63029,
            "unit": "ns/op",
            "extra": "18220 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "18220 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "18220 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 41901,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "30132 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 41901,
            "unit": "ns/op",
            "extra": "30132 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "30132 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "30132 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e36c0731e4712c1deffcff17c648d1304477de82",
          "message": "fix(deps): update module golang.org/x/crypto to v0.58.0 (#149)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-09T19:40:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/e36c0731e4712c1deffcff17c648d1304477de82"
        },
        "date": 1791719729234,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3450,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "353534 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3450,
            "unit": "ns/op",
            "extra": "353534 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "353534 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "353534 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 9473,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "128707 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 9473,
            "unit": "ns/op",
            "extra": "128707 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "128707 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "128707 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 116378,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "9156 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 116378,
            "unit": "ns/op",
            "extra": "9156 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9156 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9156 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 67574,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "16888 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 67574,
            "unit": "ns/op",
            "extra": "16888 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "16888 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "16888 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 70784,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "17088 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 70784,
            "unit": "ns/op",
            "extra": "17088 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "17088 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "17088 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 856.6,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "1413144 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 856.6,
            "unit": "ns/op",
            "extra": "1413144 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1413144 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1413144 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 854.2,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "1397251 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 854.2,
            "unit": "ns/op",
            "extra": "1397251 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1397251 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1397251 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 650.1,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1858970 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 650.1,
            "unit": "ns/op",
            "extra": "1858970 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1858970 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1858970 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 71547,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "16526 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 71547,
            "unit": "ns/op",
            "extra": "16526 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "16526 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "16526 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 46214,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "26316 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 46214,
            "unit": "ns/op",
            "extra": "26316 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "26316 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "26316 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e36c0731e4712c1deffcff17c648d1304477de82",
          "message": "fix(deps): update module golang.org/x/crypto to v0.58.0 (#149)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-09T19:40:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/e36c0731e4712c1deffcff17c648d1304477de82"
        },
        "date": 1791813951580,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4492,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "251409 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4492,
            "unit": "ns/op",
            "extra": "251409 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "251409 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "251409 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 12014,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "95998 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 12014,
            "unit": "ns/op",
            "extra": "95998 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "95998 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "95998 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 155833,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "7354 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 155833,
            "unit": "ns/op",
            "extra": "7354 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7354 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7354 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 89991,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "13318 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 89991,
            "unit": "ns/op",
            "extra": "13318 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13318 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13318 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91312,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "13132 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91312,
            "unit": "ns/op",
            "extra": "13132 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13132 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13132 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 975.4,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "1234242 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 975.4,
            "unit": "ns/op",
            "extra": "1234242 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1234242 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1234242 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 985.9,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "1209538 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 985.9,
            "unit": "ns/op",
            "extra": "1209538 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1209538 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1209538 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 710.1,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1675184 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 710.1,
            "unit": "ns/op",
            "extra": "1675184 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1675184 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1675184 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96749,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "12416 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96749,
            "unit": "ns/op",
            "extra": "12416 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12416 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12416 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59388,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "20070 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59388,
            "unit": "ns/op",
            "extra": "20070 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20070 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20070 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e36c0731e4712c1deffcff17c648d1304477de82",
          "message": "fix(deps): update module golang.org/x/crypto to v0.58.0 (#149)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-09T19:40:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/e36c0731e4712c1deffcff17c648d1304477de82"
        },
        "date": 1791897510689,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5131,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "218727 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5131,
            "unit": "ns/op",
            "extra": "218727 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "218727 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "218727 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15141,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "79941 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15141,
            "unit": "ns/op",
            "extra": "79941 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "79941 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "79941 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 185788,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "6320 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 185788,
            "unit": "ns/op",
            "extra": "6320 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6320 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6320 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 108819,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "9504 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 108819,
            "unit": "ns/op",
            "extra": "9504 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "9504 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "9504 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107325,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107325,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1223,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "872890 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1223,
            "unit": "ns/op",
            "extra": "872890 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "872890 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "872890 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1248,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "848182 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1248,
            "unit": "ns/op",
            "extra": "848182 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "848182 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "848182 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 884.9,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1346036 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 884.9,
            "unit": "ns/op",
            "extra": "1346036 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1346036 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1346036 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 113005,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 113005,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 71847,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "16842 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 71847,
            "unit": "ns/op",
            "extra": "16842 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16842 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16842 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e36c0731e4712c1deffcff17c648d1304477de82",
          "message": "fix(deps): update module golang.org/x/crypto to v0.58.0 (#149)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-09T19:40:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/e36c0731e4712c1deffcff17c648d1304477de82"
        },
        "date": 1791975538452,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5501,
            "unit": "ns/op\t    8600 B/op\t      23 allocs/op",
            "extra": "231648 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5501,
            "unit": "ns/op",
            "extra": "231648 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "231648 times\n4 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "231648 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15476,
            "unit": "ns/op\t   10400 B/op\t      27 allocs/op",
            "extra": "74923 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15476,
            "unit": "ns/op",
            "extra": "74923 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "74923 times\n4 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "74923 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 187457,
            "unit": "ns/op\t   24176 B/op\t     118 allocs/op",
            "extra": "6246 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 187457,
            "unit": "ns/op",
            "extra": "6246 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6246 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6246 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105869,
            "unit": "ns/op\t    1617 B/op\t      24 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105869,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 108189,
            "unit": "ns/op\t    3296 B/op\t      44 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 108189,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1241,
            "unit": "ns/op\t     736 B/op\t       8 allocs/op",
            "extra": "877996 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1241,
            "unit": "ns/op",
            "extra": "877996 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "877996 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "877996 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1253,
            "unit": "ns/op\t     720 B/op\t       8 allocs/op",
            "extra": "873438 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1253,
            "unit": "ns/op",
            "extra": "873438 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "873438 times\n4 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "873438 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 936.4,
            "unit": "ns/op\t    2448 B/op\t       4 allocs/op",
            "extra": "1321530 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 936.4,
            "unit": "ns/op",
            "extra": "1321530 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1321530 times\n4 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1321530 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 112402,
            "unit": "ns/op\t   13432 B/op\t     117 allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 112402,
            "unit": "ns/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 73031,
            "unit": "ns/op\t   15176 B/op\t     205 allocs/op",
            "extra": "15422 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 73031,
            "unit": "ns/op",
            "extra": "15422 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "15422 times\n4 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "15422 times\n4 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "id": "14c3e917e28a0f4eec3a8c3c8fe38b3410c1f282",
          "message": "ci: store median of 6 bench samples at 2 CPUs\n\nRun go test -count=6 -cpu=2 and collapse each benchmark to a median\nline before github-action-benchmark records it. Raise alert-threshold\nto 150% and pin ubuntu-24.04.",
          "timestamp": "2026-10-14T14:53:19Z",
          "url": "https://github.com/moov-io/signedxml/commit/14c3e917e28a0f4eec3a8c3c8fe38b3410c1f282"
        },
        "date": 1791989811512,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4739.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "244338 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4739.5,
            "unit": "ns/op",
            "extra": "244338 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "244338 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "244338 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14852.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "81894 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14852.5,
            "unit": "ns/op",
            "extra": "81894 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "81894 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "81894 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 158116,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7212 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 158116,
            "unit": "ns/op",
            "extra": "7212 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7212 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7212 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 89569.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13383 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 89569.5,
            "unit": "ns/op",
            "extra": "13383 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13383 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13383 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 90787,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13206 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 90787,
            "unit": "ns/op",
            "extra": "13206 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13206 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13206 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1058,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1058,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1073.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1073.5,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 815.3,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1464789 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 815.3,
            "unit": "ns/op",
            "extra": "1464789 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1464789 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1464789 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 95812.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12513 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 95812.5,
            "unit": "ns/op",
            "extra": "12513 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12513 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12513 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 62784.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19064 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 62784.5,
            "unit": "ns/op",
            "extra": "19064 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19064 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19064 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "id": "17003e085b08f56c713f7ee241f57074d51d3eab",
          "message": "ci: keep bench.yml on ubuntu-24.04\n\nRenovate automerged ubuntu-26.04 onto the benchmark workflow. Pin\n24.04 again and ignore that package in bench.yml so nightly samples\nstay comparable.",
          "timestamp": "2026-10-14T14:59:50Z",
          "url": "https://github.com/moov-io/signedxml/commit/17003e085b08f56c713f7ee241f57074d51d3eab"
        },
        "date": 1791991212787,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4185,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "282111 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4185,
            "unit": "ns/op",
            "extra": "282111 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "282111 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "282111 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11635,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "102596 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11635,
            "unit": "ns/op",
            "extra": "102596 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "102596 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "102596 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 155968,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7328 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 155968,
            "unit": "ns/op",
            "extra": "7328 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7328 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7328 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90206.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13312 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90206.5,
            "unit": "ns/op",
            "extra": "13312 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13312 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13312 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91382.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91382.5,
            "unit": "ns/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 960.45,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1249956 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 960.45,
            "unit": "ns/op",
            "extra": "1249956 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1249956 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1249956 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 970.15,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1235859 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 970.15,
            "unit": "ns/op",
            "extra": "1235859 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1235859 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1235859 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 678.1,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1769385 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 678.1,
            "unit": "ns/op",
            "extra": "1769385 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1769385 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1769385 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96120,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12464 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96120,
            "unit": "ns/op",
            "extra": "12464 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12464 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12464 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59600.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20175 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59600.5,
            "unit": "ns/op",
            "extra": "20175 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20175 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20175 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "id": "17003e085b08f56c713f7ee241f57074d51d3eab",
          "message": "ci: keep bench.yml on ubuntu-24.04\n\nRenovate automerged ubuntu-26.04 onto the benchmark workflow. Pin\n24.04 again and ignore that package in bench.yml so nightly samples\nstay comparable.",
          "timestamp": "2026-10-14T14:59:50Z",
          "url": "https://github.com/moov-io/signedxml/commit/17003e085b08f56c713f7ee241f57074d51d3eab"
        },
        "date": 1791991793635,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4584,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "264759 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4584,
            "unit": "ns/op",
            "extra": "264759 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "264759 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "264759 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14179,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "84462 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14179,
            "unit": "ns/op",
            "extra": "84462 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "84462 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "84462 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 155351,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7375 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 155351,
            "unit": "ns/op",
            "extra": "7375 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7375 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7375 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 87261.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13675 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 87261.5,
            "unit": "ns/op",
            "extra": "13675 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13675 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13675 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 88393,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13615 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 88393,
            "unit": "ns/op",
            "extra": "13615 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13615 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13615 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1021,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1021,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1026.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1026.5,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 799.7,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1527109 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 799.7,
            "unit": "ns/op",
            "extra": "1527109 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1527109 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1527109 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 92940.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12889 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 92940.5,
            "unit": "ns/op",
            "extra": "12889 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12889 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12889 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 60338,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19833 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 60338,
            "unit": "ns/op",
            "extra": "19833 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19833 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19833 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "id": "17003e085b08f56c713f7ee241f57074d51d3eab",
          "message": "ci: keep bench.yml on ubuntu-24.04\n\nRenovate automerged ubuntu-26.04 onto the benchmark workflow. Pin\n24.04 again and ignore that package in bench.yml so nightly samples\nstay comparable.",
          "timestamp": "2026-10-14T14:59:50Z",
          "url": "https://github.com/moov-io/signedxml/commit/17003e085b08f56c713f7ee241f57074d51d3eab"
        },
        "date": 1792060898904,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4603,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "251449 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4603,
            "unit": "ns/op",
            "extra": "251449 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "251449 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "251449 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 13799.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "86510 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 13799.5,
            "unit": "ns/op",
            "extra": "86510 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "86510 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "86510 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 150234,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7636 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 150234,
            "unit": "ns/op",
            "extra": "7636 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7636 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7636 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 86610,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13905 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 86610,
            "unit": "ns/op",
            "extra": "13905 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13905 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13905 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 90310.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13314 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 90310.5,
            "unit": "ns/op",
            "extra": "13314 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13314 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13314 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1057,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1057,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1055,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1055,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 797.9,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1498474 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 797.9,
            "unit": "ns/op",
            "extra": "1498474 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1498474 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1498474 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 95909,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12464 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 95909,
            "unit": "ns/op",
            "extra": "12464 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12464 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12464 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 63382.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19065 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 63382.5,
            "unit": "ns/op",
            "extra": "19065 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19065 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19065 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "204c583e79d4371e5264894222fefea1bb636849",
          "message": "chore(deps): update github/codeql-action action to v4.39.0 (#151)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-15T17:00:41Z",
          "url": "https://github.com/moov-io/signedxml/commit/204c583e79d4371e5264894222fefea1bb636849"
        },
        "date": 1792146523883,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4177.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "276691 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4177.5,
            "unit": "ns/op",
            "extra": "276691 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "276691 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "276691 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11723,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "101150 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11723,
            "unit": "ns/op",
            "extra": "101150 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "101150 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "101150 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 156403.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7281 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 156403.5,
            "unit": "ns/op",
            "extra": "7281 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7281 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7281 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 89958.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13342 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 89958.5,
            "unit": "ns/op",
            "extra": "13342 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13342 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13342 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91252,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13152 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91252,
            "unit": "ns/op",
            "extra": "13152 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13152 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13152 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 962.3,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1247976 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 962.3,
            "unit": "ns/op",
            "extra": "1247976 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1247976 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1247976 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 974.2,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1231836 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 974.2,
            "unit": "ns/op",
            "extra": "1231836 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1231836 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1231836 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 682.15,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1745408 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 682.15,
            "unit": "ns/op",
            "extra": "1745408 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1745408 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1745408 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96564.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12442 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96564.5,
            "unit": "ns/op",
            "extra": "12442 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12442 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12442 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59805,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20070 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59805,
            "unit": "ns/op",
            "extra": "20070 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20070 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20070 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "204c583e79d4371e5264894222fefea1bb636849",
          "message": "chore(deps): update github/codeql-action action to v4.39.0 (#151)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-15T17:00:41Z",
          "url": "https://github.com/moov-io/signedxml/commit/204c583e79d4371e5264894222fefea1bb636849"
        },
        "date": 1792231190947,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4833,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "246356 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4833,
            "unit": "ns/op",
            "extra": "246356 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "246356 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "246356 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14708.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "80294 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14708.5,
            "unit": "ns/op",
            "extra": "80294 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "80294 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "80294 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 158066,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7257 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 158066,
            "unit": "ns/op",
            "extra": "7257 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7257 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7257 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 89601,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13366 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 89601,
            "unit": "ns/op",
            "extra": "13366 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13366 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13366 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 90989,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13174 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 90989,
            "unit": "ns/op",
            "extra": "13174 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13174 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13174 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1065.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1065.5,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1077.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1077.5,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 802.1,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1492429 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 802.1,
            "unit": "ns/op",
            "extra": "1492429 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1492429 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1492429 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96422,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12403 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96422,
            "unit": "ns/op",
            "extra": "12403 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12403 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12403 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 63205.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 63205.5,
            "unit": "ns/op",
            "extra": "19000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19000 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "204c583e79d4371e5264894222fefea1bb636849",
          "message": "chore(deps): update github/codeql-action action to v4.39.0 (#151)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-15T17:00:41Z",
          "url": "https://github.com/moov-io/signedxml/commit/204c583e79d4371e5264894222fefea1bb636849"
        },
        "date": 1792318360753,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5110.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "236439 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5110.5,
            "unit": "ns/op",
            "extra": "236439 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "236439 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "236439 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15505.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "77017 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15505.5,
            "unit": "ns/op",
            "extra": "77017 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "77017 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "77017 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 182553.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6252 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 182553.5,
            "unit": "ns/op",
            "extra": "6252 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6252 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6252 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105570.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105570.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 106921,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 106921,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1211.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "878038 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1211.5,
            "unit": "ns/op",
            "extra": "878038 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "878038 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "878038 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1238.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "935859 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1238.5,
            "unit": "ns/op",
            "extra": "935859 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "935859 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "935859 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 830.05,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1446354 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 830.05,
            "unit": "ns/op",
            "extra": "1446354 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1446354 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1446354 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 112171.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 112171.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72162,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16621 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72162,
            "unit": "ns/op",
            "extra": "16621 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16621 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16621 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "204c583e79d4371e5264894222fefea1bb636849",
          "message": "chore(deps): update github/codeql-action action to v4.39.0 (#151)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-15T17:00:41Z",
          "url": "https://github.com/moov-io/signedxml/commit/204c583e79d4371e5264894222fefea1bb636849"
        },
        "date": 1792410449220,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4860,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "238280 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4860,
            "unit": "ns/op",
            "extra": "238280 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "238280 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "238280 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15273.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "78560 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15273.5,
            "unit": "ns/op",
            "extra": "78560 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "78560 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "78560 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 181594,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6295 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 181594,
            "unit": "ns/op",
            "extra": "6295 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6295 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6295 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105618,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105618,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 106825,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 106825,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1195.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "898641 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1195.5,
            "unit": "ns/op",
            "extra": "898641 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "898641 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "898641 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1233.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "885741 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1233.5,
            "unit": "ns/op",
            "extra": "885741 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "885741 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "885741 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 819.3,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1463944 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 819.3,
            "unit": "ns/op",
            "extra": "1463944 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1463944 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1463944 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 111903.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 111903.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 71457,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16737 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 71457,
            "unit": "ns/op",
            "extra": "16737 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16737 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16737 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "204c583e79d4371e5264894222fefea1bb636849",
          "message": "chore(deps): update github/codeql-action action to v4.39.0 (#151)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-15T17:00:41Z",
          "url": "https://github.com/moov-io/signedxml/commit/204c583e79d4371e5264894222fefea1bb636849"
        },
        "date": 1792493278516,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 2689,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "448089 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 2689,
            "unit": "ns/op",
            "extra": "448089 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "448089 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "448089 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8047.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "150225 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8047.5,
            "unit": "ns/op",
            "extra": "150225 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "150225 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "150225 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 102426,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 102426,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 61602,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "19467 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 61602,
            "unit": "ns/op",
            "extra": "19467 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "19467 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "19467 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 62106.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "19363 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 62106.5,
            "unit": "ns/op",
            "extra": "19363 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "19363 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "19363 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 736.25,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1623021 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 736.25,
            "unit": "ns/op",
            "extra": "1623021 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1623021 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1623021 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 764.3,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1566807 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 764.3,
            "unit": "ns/op",
            "extra": "1566807 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1566807 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1566807 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 553.65,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2138900 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 553.65,
            "unit": "ns/op",
            "extra": "2138900 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2138900 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2138900 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 65051,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "18474 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 65051,
            "unit": "ns/op",
            "extra": "18474 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "18474 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "18474 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 40913,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "29302 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 40913,
            "unit": "ns/op",
            "extra": "29302 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "29302 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "29302 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "77ceb667cecbbb6d4b8decf921906a1426ef9756",
          "message": "chore(deps): update go toolchain directive to v1.27.3 (#152)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-20T14:46:33Z",
          "url": "https://github.com/moov-io/signedxml/commit/77ceb667cecbbb6d4b8decf921906a1426ef9756"
        },
        "date": 1792580371243,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4988.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "239506 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4988.5,
            "unit": "ns/op",
            "extra": "239506 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "239506 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "239506 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15341.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "78361 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15341.5,
            "unit": "ns/op",
            "extra": "78361 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "78361 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "78361 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 182552.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6290 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 182552.5,
            "unit": "ns/op",
            "extra": "6290 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6290 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6290 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105646.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105646.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 106961.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 106961.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1201,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "944502 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1201,
            "unit": "ns/op",
            "extra": "944502 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "944502 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "944502 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1232.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "929322 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1232.5,
            "unit": "ns/op",
            "extra": "929322 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "929322 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "929322 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 831.8,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1462180 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 831.8,
            "unit": "ns/op",
            "extra": "1462180 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1462180 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1462180 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 112701,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 112701,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 71897.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16656 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 71897.5,
            "unit": "ns/op",
            "extra": "16656 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16656 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16656 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fc7693c6e4d09de90446b2ecc1677cb80e937c0c",
          "message": "chore(deps): update github/codeql-action action to v4.39.1 (#153)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-21T17:14:50Z",
          "url": "https://github.com/moov-io/signedxml/commit/fc7693c6e4d09de90446b2ecc1677cb80e937c0c"
        },
        "date": 1792666733790,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 2964.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "391815 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 2964.5,
            "unit": "ns/op",
            "extra": "391815 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "391815 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "391815 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8800,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "135868 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8800,
            "unit": "ns/op",
            "extra": "135868 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "135868 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "135868 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 107572,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 107572,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 62468.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "19050 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 62468.5,
            "unit": "ns/op",
            "extra": "19050 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "19050 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "19050 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 63770,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "18915 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 63770,
            "unit": "ns/op",
            "extra": "18915 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "18915 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "18915 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 775,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1558218 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 775,
            "unit": "ns/op",
            "extra": "1558218 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1558218 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1558218 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 783.9,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1525134 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 783.9,
            "unit": "ns/op",
            "extra": "1525134 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1525134 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1525134 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 593.15,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2060923 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 593.15,
            "unit": "ns/op",
            "extra": "2060923 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2060923 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2060923 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 66688,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "18144 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 66688,
            "unit": "ns/op",
            "extra": "18144 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "18144 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "18144 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 42652.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "28465 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 42652.5,
            "unit": "ns/op",
            "extra": "28465 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "28465 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "28465 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fc7693c6e4d09de90446b2ecc1677cb80e937c0c",
          "message": "chore(deps): update github/codeql-action action to v4.39.1 (#153)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-21T17:14:50Z",
          "url": "https://github.com/moov-io/signedxml/commit/fc7693c6e4d09de90446b2ecc1677cb80e937c0c"
        },
        "date": 1792752686898,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4171.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "282578 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4171.5,
            "unit": "ns/op",
            "extra": "282578 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "282578 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "282578 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11616.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "103176 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11616.5,
            "unit": "ns/op",
            "extra": "103176 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "103176 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "103176 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 154598,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7399 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 154598,
            "unit": "ns/op",
            "extra": "7399 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7399 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7399 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 89961.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13326 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 89961.5,
            "unit": "ns/op",
            "extra": "13326 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13326 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13326 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91059.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13168 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91059.5,
            "unit": "ns/op",
            "extra": "13168 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13168 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13168 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 953.9,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1258087 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 953.9,
            "unit": "ns/op",
            "extra": "1258087 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1258087 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1258087 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1012,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1234688 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1012,
            "unit": "ns/op",
            "extra": "1234688 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1234688 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1234688 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 739.35,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1702318 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 739.35,
            "unit": "ns/op",
            "extra": "1702318 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1702318 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1702318 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 100175.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 100175.5,
            "unit": "ns/op",
            "extra": "12000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 61287.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19406 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 61287.5,
            "unit": "ns/op",
            "extra": "19406 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19406 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19406 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fc7693c6e4d09de90446b2ecc1677cb80e937c0c",
          "message": "chore(deps): update github/codeql-action action to v4.39.1 (#153)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-21T17:14:50Z",
          "url": "https://github.com/moov-io/signedxml/commit/fc7693c6e4d09de90446b2ecc1677cb80e937c0c"
        },
        "date": 1792836399007,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4178.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "282954 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4178.5,
            "unit": "ns/op",
            "extra": "282954 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "282954 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "282954 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11607,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "103490 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11607,
            "unit": "ns/op",
            "extra": "103490 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "103490 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "103490 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 154627,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7416 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 154627,
            "unit": "ns/op",
            "extra": "7416 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7416 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7416 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 89984,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13328 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 89984,
            "unit": "ns/op",
            "extra": "13328 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13328 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13328 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91056,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13161 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91056,
            "unit": "ns/op",
            "extra": "13161 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13161 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13161 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 956.85,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1252600 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 956.85,
            "unit": "ns/op",
            "extra": "1252600 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1252600 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1252600 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 970.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1235647 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 970.5,
            "unit": "ns/op",
            "extra": "1235647 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1235647 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1235647 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 666.7,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1795585 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 666.7,
            "unit": "ns/op",
            "extra": "1795585 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1795585 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1795585 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 95571.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12548 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 95571.5,
            "unit": "ns/op",
            "extra": "12548 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12548 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12548 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59081,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20314 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59081,
            "unit": "ns/op",
            "extra": "20314 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20314 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20314 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fc7693c6e4d09de90446b2ecc1677cb80e937c0c",
          "message": "chore(deps): update github/codeql-action action to v4.39.1 (#153)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-21T17:14:50Z",
          "url": "https://github.com/moov-io/signedxml/commit/fc7693c6e4d09de90446b2ecc1677cb80e937c0c"
        },
        "date": 1792924305478,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 2850.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "412983 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 2850.5,
            "unit": "ns/op",
            "extra": "412983 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "412983 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "412983 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8732,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "139956 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8732,
            "unit": "ns/op",
            "extra": "139956 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "139956 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "139956 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 108698,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 108698,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 62987.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "19065 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 62987.5,
            "unit": "ns/op",
            "extra": "19065 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "19065 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "19065 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 64001.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "18932 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 64001.5,
            "unit": "ns/op",
            "extra": "18932 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "18932 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "18932 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 768.55,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1567153 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 768.55,
            "unit": "ns/op",
            "extra": "1567153 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1567153 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1567153 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 776.05,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1545787 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 776.05,
            "unit": "ns/op",
            "extra": "1545787 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1545787 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1545787 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 550.45,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2160200 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 550.45,
            "unit": "ns/op",
            "extra": "2160200 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2160200 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2160200 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 67016,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "18051 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 67016,
            "unit": "ns/op",
            "extra": "18051 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "18051 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "18051 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 41945.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "28609 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 41945.5,
            "unit": "ns/op",
            "extra": "28609 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "28609 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "28609 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fc7693c6e4d09de90446b2ecc1677cb80e937c0c",
          "message": "chore(deps): update github/codeql-action action to v4.39.1 (#153)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-10-21T17:14:50Z",
          "url": "https://github.com/moov-io/signedxml/commit/fc7693c6e4d09de90446b2ecc1677cb80e937c0c"
        },
        "date": 1793016237055,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 2702.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "446386 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 2702.5,
            "unit": "ns/op",
            "extra": "446386 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "446386 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "446386 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8123,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "150476 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8123,
            "unit": "ns/op",
            "extra": "150476 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "150476 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "150476 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 101670,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 101670,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 59467,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "20251 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 59467,
            "unit": "ns/op",
            "extra": "20251 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "20251 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "20251 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 60655.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "19647 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 60655.5,
            "unit": "ns/op",
            "extra": "19647 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "19647 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "19647 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 721.2,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1670584 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 721.2,
            "unit": "ns/op",
            "extra": "1670584 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1670584 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1670584 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 735.4,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1645532 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 735.4,
            "unit": "ns/op",
            "extra": "1645532 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1645532 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1645532 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 550.7,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2203032 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 550.7,
            "unit": "ns/op",
            "extra": "2203032 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2203032 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2203032 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 61784.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "19245 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 61784.5,
            "unit": "ns/op",
            "extra": "19245 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "19245 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "19245 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 39539.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "30549 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 39539.5,
            "unit": "ns/op",
            "extra": "30549 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "30549 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "30549 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fbadacf0cd4560762922b2e2e154b3208caae191",
          "message": "fix: bound InclusiveNamespaces PrefixList during exclusive c14n (#156)\n\nv1.4.1 capped in-scope xmlns maps but still split PrefixList without a\nlimit and walked every token at every element. Scan the attribute in\nplace, cap unique prefixes at 8192, and intersect the set with in-scope\nnamespaces so cost follows the existing namespace bound.\n\nReported-by: Naor Yaacov",
          "timestamp": "2026-10-26T20:04:39Z",
          "url": "https://github.com/moov-io/signedxml/commit/fbadacf0cd4560762922b2e2e154b3208caae191"
        },
        "date": 1793100247529,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4223.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "279132 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4223.5,
            "unit": "ns/op",
            "extra": "279132 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "279132 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "279132 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11736,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "100404 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11736,
            "unit": "ns/op",
            "extra": "100404 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "100404 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "100404 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 156378.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7280 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 156378.5,
            "unit": "ns/op",
            "extra": "7280 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7280 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7280 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90134,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13322 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90134,
            "unit": "ns/op",
            "extra": "13322 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13322 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13322 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91402.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13131 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91402.5,
            "unit": "ns/op",
            "extra": "13131 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13131 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13131 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 964.7,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1247594 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 964.7,
            "unit": "ns/op",
            "extra": "1247594 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1247594 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1247594 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 976,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1230518 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 976,
            "unit": "ns/op",
            "extra": "1230518 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1230518 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1230518 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 677.4,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1794555 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 677.4,
            "unit": "ns/op",
            "extra": "1794555 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1794555 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1794555 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96855,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12402 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96855,
            "unit": "ns/op",
            "extra": "12402 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12402 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12402 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 60003,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19981 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 60003,
            "unit": "ns/op",
            "extra": "19981 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19981 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19981 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fbadacf0cd4560762922b2e2e154b3208caae191",
          "message": "fix: bound InclusiveNamespaces PrefixList during exclusive c14n (#156)\n\nv1.4.1 capped in-scope xmlns maps but still split PrefixList without a\nlimit and walked every token at every element. Scan the attribute in\nplace, cap unique prefixes at 8192, and intersect the set with in-scope\nnamespaces so cost follows the existing namespace bound.\n\nReported-by: Naor Yaacov",
          "timestamp": "2026-10-26T20:04:39Z",
          "url": "https://github.com/moov-io/signedxml/commit/fbadacf0cd4560762922b2e2e154b3208caae191"
        },
        "date": 1793188655912,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4105,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "287401 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4105,
            "unit": "ns/op",
            "extra": "287401 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "287401 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "287401 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11533,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "102986 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11533,
            "unit": "ns/op",
            "extra": "102986 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "102986 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "102986 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 155986.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7363 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 155986.5,
            "unit": "ns/op",
            "extra": "7363 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7363 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7363 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 89952.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13323 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 89952.5,
            "unit": "ns/op",
            "extra": "13323 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13323 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13323 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91370.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13125 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91370.5,
            "unit": "ns/op",
            "extra": "13125 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13125 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13125 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 961.9,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1249080 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 961.9,
            "unit": "ns/op",
            "extra": "1249080 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1249080 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1249080 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 971.15,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1235916 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 971.15,
            "unit": "ns/op",
            "extra": "1235916 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1235916 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1235916 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 650.75,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1815873 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 650.75,
            "unit": "ns/op",
            "extra": "1815873 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1815873 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1815873 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 95901.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 95901.5,
            "unit": "ns/op",
            "extra": "12507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59161.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20124 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59161.5,
            "unit": "ns/op",
            "extra": "20124 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20124 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20124 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fbadacf0cd4560762922b2e2e154b3208caae191",
          "message": "fix: bound InclusiveNamespaces PrefixList during exclusive c14n (#156)\n\nv1.4.1 capped in-scope xmlns maps but still split PrefixList without a\nlimit and walked every token at every element. Scan the attribute in\nplace, cap unique prefixes at 8192, and intersect the set with in-scope\nnamespaces so cost follows the existing namespace bound.\n\nReported-by: Naor Yaacov",
          "timestamp": "2026-10-26T20:04:39Z",
          "url": "https://github.com/moov-io/signedxml/commit/fbadacf0cd4560762922b2e2e154b3208caae191"
        },
        "date": 1793275552287,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4666.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "253308 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4666.5,
            "unit": "ns/op",
            "extra": "253308 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "253308 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "253308 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14200.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "84079 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14200.5,
            "unit": "ns/op",
            "extra": "84079 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "84079 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "84079 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 151773.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7580 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 151773.5,
            "unit": "ns/op",
            "extra": "7580 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7580 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7580 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 87603,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13684 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 87603,
            "unit": "ns/op",
            "extra": "13684 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13684 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13684 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 88900.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13501 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 88900.5,
            "unit": "ns/op",
            "extra": "13501 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13501 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13501 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1039,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1039,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1046,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1046,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 780.2,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1560789 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 780.2,
            "unit": "ns/op",
            "extra": "1560789 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1560789 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1560789 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 92969.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12925 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 92969.5,
            "unit": "ns/op",
            "extra": "12925 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12925 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12925 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 61034.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19504 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 61034.5,
            "unit": "ns/op",
            "extra": "19504 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19504 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19504 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fbadacf0cd4560762922b2e2e154b3208caae191",
          "message": "fix: bound InclusiveNamespaces PrefixList during exclusive c14n (#156)\n\nv1.4.1 capped in-scope xmlns maps but still split PrefixList without a\nlimit and walked every token at every element. Scan the attribute in\nplace, cap unique prefixes at 8192, and intersect the set with in-scope\nnamespaces so cost follows the existing namespace bound.\n\nReported-by: Naor Yaacov",
          "timestamp": "2026-10-26T20:04:39Z",
          "url": "https://github.com/moov-io/signedxml/commit/fbadacf0cd4560762922b2e2e154b3208caae191"
        },
        "date": 1793361508715,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5074,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "237091 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5074,
            "unit": "ns/op",
            "extra": "237091 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "237091 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "237091 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15595,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "75974 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15595,
            "unit": "ns/op",
            "extra": "75974 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "75974 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "75974 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 183717.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6225 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 183717.5,
            "unit": "ns/op",
            "extra": "6225 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6225 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6225 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 106553,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 106553,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107262.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107262.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1215,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "868036 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1215,
            "unit": "ns/op",
            "extra": "868036 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "868036 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "868036 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1242.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "867764 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1242.5,
            "unit": "ns/op",
            "extra": "867764 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "867764 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "867764 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 858.1,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1409262 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 858.1,
            "unit": "ns/op",
            "extra": "1409262 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1409262 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1409262 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 113138.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "9976 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 113138.5,
            "unit": "ns/op",
            "extra": "9976 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "9976 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "9976 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72866.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16483 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72866.5,
            "unit": "ns/op",
            "extra": "16483 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16483 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16483 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fbadacf0cd4560762922b2e2e154b3208caae191",
          "message": "fix: bound InclusiveNamespaces PrefixList during exclusive c14n (#156)\n\nv1.4.1 capped in-scope xmlns maps but still split PrefixList without a\nlimit and walked every token at every element. Scan the attribute in\nplace, cap unique prefixes at 8192, and intersect the set with in-scope\nnamespaces so cost follows the existing namespace bound.\n\nReported-by: Naor Yaacov",
          "timestamp": "2026-10-26T20:04:39Z",
          "url": "https://github.com/moov-io/signedxml/commit/fbadacf0cd4560762922b2e2e154b3208caae191"
        },
        "date": 1793446305255,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5055.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "232602 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5055.5,
            "unit": "ns/op",
            "extra": "232602 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "232602 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "232602 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15734,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "76110 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15734,
            "unit": "ns/op",
            "extra": "76110 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "76110 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "76110 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 184244.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6189 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 184244.5,
            "unit": "ns/op",
            "extra": "6189 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6189 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6189 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105716,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105716,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107050.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107050.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1208,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "875580 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1208,
            "unit": "ns/op",
            "extra": "875580 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "875580 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "875580 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1239,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "862738 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1239,
            "unit": "ns/op",
            "extra": "862738 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "862738 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "862738 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 837.25,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1446010 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 837.25,
            "unit": "ns/op",
            "extra": "1446010 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1446010 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1446010 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 113117.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 113117.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72851,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16556 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72851,
            "unit": "ns/op",
            "extra": "16556 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16556 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16556 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fbadacf0cd4560762922b2e2e154b3208caae191",
          "message": "fix: bound InclusiveNamespaces PrefixList during exclusive c14n (#156)\n\nv1.4.1 capped in-scope xmlns maps but still split PrefixList without a\nlimit and walked every token at every element. Scan the attribute in\nplace, cap unique prefixes at 8192, and intersect the set with in-scope\nnamespaces so cost follows the existing namespace bound.\n\nReported-by: Naor Yaacov",
          "timestamp": "2026-10-26T20:04:39Z",
          "url": "https://github.com/moov-io/signedxml/commit/fbadacf0cd4560762922b2e2e154b3208caae191"
        },
        "date": 1793536216912,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4786.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "247903 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4786.5,
            "unit": "ns/op",
            "extra": "247903 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "247903 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "247903 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14863.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "80810 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14863.5,
            "unit": "ns/op",
            "extra": "80810 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "80810 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "80810 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 160214.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7216 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 160214.5,
            "unit": "ns/op",
            "extra": "7216 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7216 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7216 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90158.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13288 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90158.5,
            "unit": "ns/op",
            "extra": "13288 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13288 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13288 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91537,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13118 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91537,
            "unit": "ns/op",
            "extra": "13118 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13118 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13118 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1072.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1072.5,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1081.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "994328 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1081.5,
            "unit": "ns/op",
            "extra": "994328 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "994328 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "994328 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 831.3,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1447314 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 831.3,
            "unit": "ns/op",
            "extra": "1447314 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1447314 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1447314 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 97566,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12307 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 97566,
            "unit": "ns/op",
            "extra": "12307 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12307 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12307 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 63868.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "18831 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 63868.5,
            "unit": "ns/op",
            "extra": "18831 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "18831 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "18831 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fbadacf0cd4560762922b2e2e154b3208caae191",
          "message": "fix: bound InclusiveNamespaces PrefixList during exclusive c14n (#156)\n\nv1.4.1 capped in-scope xmlns maps but still split PrefixList without a\nlimit and walked every token at every element. Scan the attribute in\nplace, cap unique prefixes at 8192, and intersect the set with in-scope\nnamespaces so cost follows the existing namespace bound.\n\nReported-by: Naor Yaacov",
          "timestamp": "2026-10-26T20:04:39Z",
          "url": "https://github.com/moov-io/signedxml/commit/fbadacf0cd4560762922b2e2e154b3208caae191"
        },
        "date": 1793629668478,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5051.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "233284 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5051.5,
            "unit": "ns/op",
            "extra": "233284 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "233284 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "233284 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15507.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "76879 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15507.5,
            "unit": "ns/op",
            "extra": "76879 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "76879 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "76879 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 183268,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6199 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 183268,
            "unit": "ns/op",
            "extra": "6199 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6199 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6199 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105728.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105728.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107118,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107118,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1209.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "880435 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1209.5,
            "unit": "ns/op",
            "extra": "880435 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "880435 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "880435 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1243,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "864409 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1243,
            "unit": "ns/op",
            "extra": "864409 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "864409 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "864409 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 856.8,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1417974 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 856.8,
            "unit": "ns/op",
            "extra": "1417974 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1417974 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1417974 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 112870.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 112870.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72459,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16584 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72459,
            "unit": "ns/op",
            "extra": "16584 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16584 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16584 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fb5465da12f1acbf7466fc6af112e18d4c40d828",
          "message": "chore(deps): update github/codeql-action action to v4.39.2 (#157)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-03T11:39:15Z",
          "url": "https://github.com/moov-io/signedxml/commit/fb5465da12f1acbf7466fc6af112e18d4c40d828"
        },
        "date": 1793712383672,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5120.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "235801 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5120.5,
            "unit": "ns/op",
            "extra": "235801 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "235801 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "235801 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15596.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "76113 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15596.5,
            "unit": "ns/op",
            "extra": "76113 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "76113 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "76113 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 185972.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6200 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 185972.5,
            "unit": "ns/op",
            "extra": "6200 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6200 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6200 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 106265.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 106265.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107508,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107508,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1214.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "872869 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1214.5,
            "unit": "ns/op",
            "extra": "872869 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "872869 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "872869 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1244,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "857505 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1244,
            "unit": "ns/op",
            "extra": "857505 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "857505 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "857505 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 860.3,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1391257 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 860.3,
            "unit": "ns/op",
            "extra": "1391257 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1391257 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1391257 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 113787.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 113787.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72921,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72921,
            "unit": "ns/op",
            "extra": "16507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16507 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fb5465da12f1acbf7466fc6af112e18d4c40d828",
          "message": "chore(deps): update github/codeql-action action to v4.39.2 (#157)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-03T11:39:15Z",
          "url": "https://github.com/moov-io/signedxml/commit/fb5465da12f1acbf7466fc6af112e18d4c40d828"
        },
        "date": 1793799482452,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4166.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "268239 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4166.5,
            "unit": "ns/op",
            "extra": "268239 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "268239 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "268239 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11609.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "103604 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11609.5,
            "unit": "ns/op",
            "extra": "103604 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "103604 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "103604 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 155049.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7252 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 155049.5,
            "unit": "ns/op",
            "extra": "7252 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7252 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7252 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90005,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13314 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90005,
            "unit": "ns/op",
            "extra": "13314 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13314 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13314 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91309,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13128 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91309,
            "unit": "ns/op",
            "extra": "13128 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13128 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13128 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 958.1,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1248991 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 958.1,
            "unit": "ns/op",
            "extra": "1248991 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1248991 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1248991 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 974.15,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1239020 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 974.15,
            "unit": "ns/op",
            "extra": "1239020 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1239020 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1239020 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 666.35,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1819986 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 666.35,
            "unit": "ns/op",
            "extra": "1819986 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1819986 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1819986 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 95992,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 95992,
            "unit": "ns/op",
            "extra": "12507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12507 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59270.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20257 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59270.5,
            "unit": "ns/op",
            "extra": "20257 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20257 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20257 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "dfb66ff2eeab007ef84ce13cdf9561a011b759e9",
          "message": "chore(deps): update github/codeql-action action to v4.39.3 (#158)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-04T19:47:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/dfb66ff2eeab007ef84ce13cdf9561a011b759e9"
        },
        "date": 1793886625109,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5015.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "230166 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5015.5,
            "unit": "ns/op",
            "extra": "230166 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "230166 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "230166 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15596,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "76510 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15596,
            "unit": "ns/op",
            "extra": "76510 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "76510 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "76510 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 183975.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6142 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 183975.5,
            "unit": "ns/op",
            "extra": "6142 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6142 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6142 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 106038.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 106038.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107526.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107526.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1214.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "862120 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1214.5,
            "unit": "ns/op",
            "extra": "862120 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "862120 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "862120 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1250,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "852586 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1250,
            "unit": "ns/op",
            "extra": "852586 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "852586 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "852586 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 858.3,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1408902 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 858.3,
            "unit": "ns/op",
            "extra": "1408902 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1408902 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1408902 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 113422.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 113422.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 73565,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16456 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 73565,
            "unit": "ns/op",
            "extra": "16456 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16456 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16456 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "dfb66ff2eeab007ef84ce13cdf9561a011b759e9",
          "message": "chore(deps): update github/codeql-action action to v4.39.3 (#158)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-04T19:47:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/dfb66ff2eeab007ef84ce13cdf9561a011b759e9"
        },
        "date": 1793972108926,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5306.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "223012 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5306.5,
            "unit": "ns/op",
            "extra": "223012 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "223012 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "223012 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14295,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "82982 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14295,
            "unit": "ns/op",
            "extra": "82982 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "82982 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "82982 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 180337,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6356 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 180337,
            "unit": "ns/op",
            "extra": "6356 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6356 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6356 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 103863.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 103863.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 105235.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 105235.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1071.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "997984 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1071.5,
            "unit": "ns/op",
            "extra": "997984 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "997984 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "997984 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1116.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "977414 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1116.5,
            "unit": "ns/op",
            "extra": "977414 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "977414 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "977414 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 920.6,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1332694 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 920.6,
            "unit": "ns/op",
            "extra": "1332694 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1332694 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1332694 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 112324.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 112324.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72615,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16526 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72615,
            "unit": "ns/op",
            "extra": "16526 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16526 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16526 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "dfb66ff2eeab007ef84ce13cdf9561a011b759e9",
          "message": "chore(deps): update github/codeql-action action to v4.39.3 (#158)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-04T19:47:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/dfb66ff2eeab007ef84ce13cdf9561a011b759e9"
        },
        "date": 1794053779782,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4055,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "283414 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4055,
            "unit": "ns/op",
            "extra": "283414 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "283414 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "283414 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11685.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "102912 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11685.5,
            "unit": "ns/op",
            "extra": "102912 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "102912 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "102912 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 155996.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7296 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 155996.5,
            "unit": "ns/op",
            "extra": "7296 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7296 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7296 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90224.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13269 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90224.5,
            "unit": "ns/op",
            "extra": "13269 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13269 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13269 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91391,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13117 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91391,
            "unit": "ns/op",
            "extra": "13117 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13117 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13117 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 962.45,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1252622 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 962.45,
            "unit": "ns/op",
            "extra": "1252622 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1252622 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1252622 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 973.95,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1233566 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 973.95,
            "unit": "ns/op",
            "extra": "1233566 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1233566 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1233566 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 656.5,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1829923 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 656.5,
            "unit": "ns/op",
            "extra": "1829923 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1829923 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1829923 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96055.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12500 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96055.5,
            "unit": "ns/op",
            "extra": "12500 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12500 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12500 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 58909,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20364 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 58909,
            "unit": "ns/op",
            "extra": "20364 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20364 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20364 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "dfb66ff2eeab007ef84ce13cdf9561a011b759e9",
          "message": "chore(deps): update github/codeql-action action to v4.39.3 (#158)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-04T19:47:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/dfb66ff2eeab007ef84ce13cdf9561a011b759e9"
        },
        "date": 1794141352454,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5054.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "234580 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5054.5,
            "unit": "ns/op",
            "extra": "234580 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "234580 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "234580 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15535,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "76156 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15535,
            "unit": "ns/op",
            "extra": "76156 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "76156 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "76156 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 183993.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6200 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 183993.5,
            "unit": "ns/op",
            "extra": "6200 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6200 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6200 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 106828.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 106828.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107426,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107426,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1204,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "866596 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1204,
            "unit": "ns/op",
            "extra": "866596 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "866596 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "866596 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1248.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "862296 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1248.5,
            "unit": "ns/op",
            "extra": "862296 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "862296 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "862296 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 832.6,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1399758 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 832.6,
            "unit": "ns/op",
            "extra": "1399758 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1399758 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1399758 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 113115,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 113115,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72642,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16500 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72642,
            "unit": "ns/op",
            "extra": "16500 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16500 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16500 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "dfb66ff2eeab007ef84ce13cdf9561a011b759e9",
          "message": "chore(deps): update github/codeql-action action to v4.39.3 (#158)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-04T19:47:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/dfb66ff2eeab007ef84ce13cdf9561a011b759e9"
        },
        "date": 1794236011220,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4780,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "244052 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4780,
            "unit": "ns/op",
            "extra": "244052 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "244052 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "244052 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14900,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "79441 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14900,
            "unit": "ns/op",
            "extra": "79441 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "79441 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "79441 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 161675,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6986 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 161675,
            "unit": "ns/op",
            "extra": "6986 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6986 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6986 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90972,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90972,
            "unit": "ns/op",
            "extra": "13194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 92309,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13020 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 92309,
            "unit": "ns/op",
            "extra": "13020 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13020 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13020 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1073.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "979419 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1073.5,
            "unit": "ns/op",
            "extra": "979419 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "979419 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "979419 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1095.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "969204 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1095.5,
            "unit": "ns/op",
            "extra": "969204 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "969204 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "969204 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 831.9,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1440160 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 831.9,
            "unit": "ns/op",
            "extra": "1440160 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1440160 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1440160 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 100254.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 100254.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 64982.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "18468 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 64982.5,
            "unit": "ns/op",
            "extra": "18468 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "18468 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "18468 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "dfb66ff2eeab007ef84ce13cdf9561a011b759e9",
          "message": "chore(deps): update github/codeql-action action to v4.39.3 (#158)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-04T19:47:29Z",
          "url": "https://github.com/moov-io/signedxml/commit/dfb66ff2eeab007ef84ce13cdf9561a011b759e9"
        },
        "date": 1794319558035,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4126,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "277915 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4126,
            "unit": "ns/op",
            "extra": "277915 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "277915 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "277915 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11586.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "104492 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11586.5,
            "unit": "ns/op",
            "extra": "104492 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "104492 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "104492 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 154979.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7208 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 154979.5,
            "unit": "ns/op",
            "extra": "7208 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7208 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7208 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90041.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13287 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90041.5,
            "unit": "ns/op",
            "extra": "13287 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13287 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13287 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91183.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13143 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91183.5,
            "unit": "ns/op",
            "extra": "13143 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13143 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13143 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 961.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1254381 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 961.5,
            "unit": "ns/op",
            "extra": "1254381 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1254381 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1254381 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 970.4,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1240423 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 970.4,
            "unit": "ns/op",
            "extra": "1240423 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1240423 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1240423 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 661.75,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1781095 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 661.75,
            "unit": "ns/op",
            "extra": "1781095 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1781095 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1781095 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 95579,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12529 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 95579,
            "unit": "ns/op",
            "extra": "12529 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12529 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12529 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 58901.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20314 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 58901.5,
            "unit": "ns/op",
            "extra": "20314 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20314 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20314 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e3e660eac6ba836550f4e68ca204d0a9d3851c51",
          "message": "chore(deps): update go toolchain directive to v1.27.4 (#159)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-10T20:46:42Z",
          "url": "https://github.com/moov-io/signedxml/commit/e3e660eac6ba836550f4e68ca204d0a9d3851c51"
        },
        "date": 1794403381325,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5394,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "220665 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5394,
            "unit": "ns/op",
            "extra": "220665 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "220665 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "220665 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 16635,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "71809 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 16635,
            "unit": "ns/op",
            "extra": "71809 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "71809 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "71809 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 184791.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6162 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 184791.5,
            "unit": "ns/op",
            "extra": "6162 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6162 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6162 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105806.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105806.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 106934,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 106934,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1205,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "867817 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1205,
            "unit": "ns/op",
            "extra": "867817 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "867817 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "867817 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1243.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "869449 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1243.5,
            "unit": "ns/op",
            "extra": "869449 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "869449 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "869449 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 841.6,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1433112 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 841.6,
            "unit": "ns/op",
            "extra": "1433112 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1433112 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1433112 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 113336.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 113336.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 73060,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16417 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 73060,
            "unit": "ns/op",
            "extra": "16417 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16417 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16417 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f8a5417ca98836a6086fcf0bc95494b0e48948a3",
          "message": "fix(deps): update module golang.org/x/crypto to v0.59.0 (#160)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-11T20:55:59Z",
          "url": "https://github.com/moov-io/signedxml/commit/f8a5417ca98836a6086fcf0bc95494b0e48948a3"
        },
        "date": 1794493657751,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5505,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "204944 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5505,
            "unit": "ns/op",
            "extra": "204944 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "204944 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "204944 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 16683,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "71862 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 16683,
            "unit": "ns/op",
            "extra": "71862 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "71862 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "71862 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 185409,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6110 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 185409,
            "unit": "ns/op",
            "extra": "6110 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6110 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6110 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105597.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105597.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107100,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107100,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1213,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "873945 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1213,
            "unit": "ns/op",
            "extra": "873945 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "873945 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "873945 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1247.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "867333 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1247.5,
            "unit": "ns/op",
            "extra": "867333 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "867333 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "867333 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 864.9,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1416304 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 864.9,
            "unit": "ns/op",
            "extra": "1416304 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1416304 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1416304 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 112921.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 112921.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72879,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16471 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72879,
            "unit": "ns/op",
            "extra": "16471 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16471 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16471 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f8a5417ca98836a6086fcf0bc95494b0e48948a3",
          "message": "fix(deps): update module golang.org/x/crypto to v0.59.0 (#160)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-11T20:55:59Z",
          "url": "https://github.com/moov-io/signedxml/commit/f8a5417ca98836a6086fcf0bc95494b0e48948a3"
        },
        "date": 1794577557066,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5546.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "216571 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5546.5,
            "unit": "ns/op",
            "extra": "216571 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "216571 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "216571 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 16801,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "71578 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 16801,
            "unit": "ns/op",
            "extra": "71578 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "71578 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "71578 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 186067.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6206 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 186067.5,
            "unit": "ns/op",
            "extra": "6206 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6206 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6206 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105573,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105573,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107003.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107003.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1220,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "859918 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1220,
            "unit": "ns/op",
            "extra": "859918 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "859918 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "859918 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1250.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "855830 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1250.5,
            "unit": "ns/op",
            "extra": "855830 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "855830 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "855830 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 847.3,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1420921 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 847.3,
            "unit": "ns/op",
            "extra": "1420921 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1420921 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1420921 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 113271,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 113271,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 73434.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16386 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 73434.5,
            "unit": "ns/op",
            "extra": "16386 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16386 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16386 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f8a5417ca98836a6086fcf0bc95494b0e48948a3",
          "message": "fix(deps): update module golang.org/x/crypto to v0.59.0 (#160)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-11T20:55:59Z",
          "url": "https://github.com/moov-io/signedxml/commit/f8a5417ca98836a6086fcf0bc95494b0e48948a3"
        },
        "date": 1794660650616,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3111,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "382492 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3111,
            "unit": "ns/op",
            "extra": "382492 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "382492 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "382492 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 9274,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "130929 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 9274,
            "unit": "ns/op",
            "extra": "130929 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "130929 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "130929 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 105664.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 105664.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 61514.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "19480 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 61514.5,
            "unit": "ns/op",
            "extra": "19480 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "19480 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "19480 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 62138.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "19286 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 62138.5,
            "unit": "ns/op",
            "extra": "19286 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "19286 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "19286 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 758.85,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1591528 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 758.85,
            "unit": "ns/op",
            "extra": "1591528 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1591528 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1591528 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 777,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1565138 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 777,
            "unit": "ns/op",
            "extra": "1565138 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1565138 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1565138 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 527.55,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2278990 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 527.55,
            "unit": "ns/op",
            "extra": "2278990 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2278990 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2278990 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 64091.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "18672 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 64091.5,
            "unit": "ns/op",
            "extra": "18672 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "18672 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "18672 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 40988,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "29349 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 40988,
            "unit": "ns/op",
            "extra": "29349 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "29349 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "29349 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f8a5417ca98836a6086fcf0bc95494b0e48948a3",
          "message": "fix(deps): update module golang.org/x/crypto to v0.59.0 (#160)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-11T20:55:59Z",
          "url": "https://github.com/moov-io/signedxml/commit/f8a5417ca98836a6086fcf0bc95494b0e48948a3"
        },
        "date": 1794748631937,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 6202.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "197836 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 6202.5,
            "unit": "ns/op",
            "extra": "197836 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "197836 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "197836 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 17936.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "66661 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 17936.5,
            "unit": "ns/op",
            "extra": "66661 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "66661 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "66661 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 187938.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6068 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 187938.5,
            "unit": "ns/op",
            "extra": "6068 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6068 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6068 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105884,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105884,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107683.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107683.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1266.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "839260 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1266.5,
            "unit": "ns/op",
            "extra": "839260 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "839260 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "839260 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1299,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "835358 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1299,
            "unit": "ns/op",
            "extra": "835358 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "835358 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "835358 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 927.3,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1287427 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 927.3,
            "unit": "ns/op",
            "extra": "1287427 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1287427 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1287427 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 115310,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 115310,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 75867,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "15891 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 75867,
            "unit": "ns/op",
            "extra": "15891 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "15891 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "15891 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f8a5417ca98836a6086fcf0bc95494b0e48948a3",
          "message": "fix(deps): update module golang.org/x/crypto to v0.59.0 (#160)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-11T20:55:59Z",
          "url": "https://github.com/moov-io/signedxml/commit/f8a5417ca98836a6086fcf0bc95494b0e48948a3"
        },
        "date": 1794839386198,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3625,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "332758 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3625,
            "unit": "ns/op",
            "extra": "332758 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "332758 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "332758 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11699,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "102640 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11699,
            "unit": "ns/op",
            "extra": "102640 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "102640 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "102640 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 123709.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9342 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 123709.5,
            "unit": "ns/op",
            "extra": "9342 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9342 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9342 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70547,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17018 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70547,
            "unit": "ns/op",
            "extra": "17018 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17018 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17018 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71489,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16766 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71489,
            "unit": "ns/op",
            "extra": "16766 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16766 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16766 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 862.1,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1393624 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 862.1,
            "unit": "ns/op",
            "extra": "1393624 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1393624 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1393624 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 873.8,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1376662 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 873.8,
            "unit": "ns/op",
            "extra": "1376662 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1376662 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1376662 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 703.1,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1714228 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 703.1,
            "unit": "ns/op",
            "extra": "1714228 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1714228 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1714228 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 76176,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15782 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 76176,
            "unit": "ns/op",
            "extra": "15782 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15782 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15782 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 50109,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "23847 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 50109,
            "unit": "ns/op",
            "extra": "23847 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "23847 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "23847 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e8462c70e2eed564931899e17c9948bde968a2a2",
          "message": "chore(deps): update actions/setup-go action to v7.1.0 (#161)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-17T10:12:08Z",
          "url": "https://github.com/moov-io/signedxml/commit/e8462c70e2eed564931899e17c9948bde968a2a2"
        },
        "date": 1794928875528,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4497.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "262975 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4497.5,
            "unit": "ns/op",
            "extra": "262975 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "262975 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "262975 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 12630.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "95037 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 12630.5,
            "unit": "ns/op",
            "extra": "95037 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "95037 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "95037 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 155981.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7248 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 155981.5,
            "unit": "ns/op",
            "extra": "7248 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7248 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7248 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 91420,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13267 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 91420,
            "unit": "ns/op",
            "extra": "13267 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13267 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13267 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91331.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91331.5,
            "unit": "ns/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 959.75,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1246864 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 959.75,
            "unit": "ns/op",
            "extra": "1246864 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1246864 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1246864 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 974.3,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1231327 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 974.3,
            "unit": "ns/op",
            "extra": "1231327 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1231327 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1231327 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 659.95,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1811630 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 659.95,
            "unit": "ns/op",
            "extra": "1811630 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1811630 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1811630 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 95968.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12493 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 95968.5,
            "unit": "ns/op",
            "extra": "12493 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12493 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12493 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59550,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20182 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59550,
            "unit": "ns/op",
            "extra": "20182 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20182 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20182 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e8462c70e2eed564931899e17c9948bde968a2a2",
          "message": "chore(deps): update actions/setup-go action to v7.1.0 (#161)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-17T10:12:08Z",
          "url": "https://github.com/moov-io/signedxml/commit/e8462c70e2eed564931899e17c9948bde968a2a2"
        },
        "date": 1795013820360,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3676,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "316556 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3676,
            "unit": "ns/op",
            "extra": "316556 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "316556 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "316556 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11667.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "102584 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11667.5,
            "unit": "ns/op",
            "extra": "102584 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "102584 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "102584 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 123513,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9517 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 123513,
            "unit": "ns/op",
            "extra": "9517 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9517 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9517 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70361.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17042 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70361.5,
            "unit": "ns/op",
            "extra": "17042 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17042 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17042 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71189.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16852 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71189.5,
            "unit": "ns/op",
            "extra": "16852 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16852 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16852 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 857.05,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1385386 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 857.05,
            "unit": "ns/op",
            "extra": "1385386 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1385386 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1385386 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 859.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1380700 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 859.5,
            "unit": "ns/op",
            "extra": "1380700 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1380700 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1380700 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 708.15,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1735126 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 708.15,
            "unit": "ns/op",
            "extra": "1735126 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1735126 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1735126 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 75685,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15817 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 75685,
            "unit": "ns/op",
            "extra": "15817 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15817 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15817 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49770.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24093 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49770.5,
            "unit": "ns/op",
            "extra": "24093 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24093 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24093 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e8462c70e2eed564931899e17c9948bde968a2a2",
          "message": "chore(deps): update actions/setup-go action to v7.1.0 (#161)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-17T10:12:08Z",
          "url": "https://github.com/moov-io/signedxml/commit/e8462c70e2eed564931899e17c9948bde968a2a2"
        },
        "date": 1795100534063,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3486,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "326298 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3486,
            "unit": "ns/op",
            "extra": "326298 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "326298 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "326298 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 9983.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "121014 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 9983.5,
            "unit": "ns/op",
            "extra": "121014 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "121014 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "121014 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 118054,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9800 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 118054,
            "unit": "ns/op",
            "extra": "9800 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9800 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9800 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 66613.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17988 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 66613.5,
            "unit": "ns/op",
            "extra": "17988 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17988 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17988 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 65114.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "18406 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 65114.5,
            "unit": "ns/op",
            "extra": "18406 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "18406 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "18406 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 797.6,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1511977 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 797.6,
            "unit": "ns/op",
            "extra": "1511977 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1511977 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1511977 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 798.65,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1500218 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 798.65,
            "unit": "ns/op",
            "extra": "1500218 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1500218 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1500218 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 586.8,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2118297 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 586.8,
            "unit": "ns/op",
            "extra": "2118297 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2118297 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2118297 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 69168.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "17458 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 69168.5,
            "unit": "ns/op",
            "extra": "17458 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "17458 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "17458 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 44480,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "27008 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 44480,
            "unit": "ns/op",
            "extra": "27008 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "27008 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "27008 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "aaa0b7c49f34b675d65719dcc014c6868c4c31eb",
          "message": "chore(deps): update github/codeql-action action to v4.39.4 (#164)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-20T13:01:47Z",
          "url": "https://github.com/moov-io/signedxml/commit/aaa0b7c49f34b675d65719dcc014c6868c4c31eb"
        },
        "date": 1795185917447,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 2973,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "392895 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 2973,
            "unit": "ns/op",
            "extra": "392895 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "392895 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "392895 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8864,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "138415 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8864,
            "unit": "ns/op",
            "extra": "138415 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "138415 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "138415 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 102318.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 102318.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 59462,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "20226 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 59462,
            "unit": "ns/op",
            "extra": "20226 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "20226 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "20226 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 61024.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "19498 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 61024.5,
            "unit": "ns/op",
            "extra": "19498 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "19498 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "19498 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 727.25,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1653531 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 727.25,
            "unit": "ns/op",
            "extra": "1653531 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1653531 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1653531 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 756.55,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1585443 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 756.55,
            "unit": "ns/op",
            "extra": "1585443 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1585443 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1585443 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 540.65,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2209374 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 540.65,
            "unit": "ns/op",
            "extra": "2209374 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2209374 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2209374 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 64816.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "18466 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 64816.5,
            "unit": "ns/op",
            "extra": "18466 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "18466 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "18466 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 41411,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "29116 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 41411,
            "unit": "ns/op",
            "extra": "29116 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "29116 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "29116 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "aaa0b7c49f34b675d65719dcc014c6868c4c31eb",
          "message": "chore(deps): update github/codeql-action action to v4.39.4 (#164)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-20T13:01:47Z",
          "url": "https://github.com/moov-io/signedxml/commit/aaa0b7c49f34b675d65719dcc014c6868c4c31eb"
        },
        "date": 1795269652307,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3657,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "338522 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3657,
            "unit": "ns/op",
            "extra": "338522 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "338522 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "338522 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11716.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "103281 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11716.5,
            "unit": "ns/op",
            "extra": "103281 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "103281 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "103281 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 124883,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9327 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 124883,
            "unit": "ns/op",
            "extra": "9327 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9327 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9327 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70615,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "16960 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70615,
            "unit": "ns/op",
            "extra": "16960 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "16960 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "16960 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71653.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16764 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71653.5,
            "unit": "ns/op",
            "extra": "16764 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16764 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16764 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 879,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1385712 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 879,
            "unit": "ns/op",
            "extra": "1385712 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1385712 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1385712 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 876.8,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1383062 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 876.8,
            "unit": "ns/op",
            "extra": "1383062 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1383062 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1383062 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 711.5,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1687723 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 711.5,
            "unit": "ns/op",
            "extra": "1687723 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1687723 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1687723 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 75793.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15829 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 75793.5,
            "unit": "ns/op",
            "extra": "15829 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15829 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15829 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49704.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24157 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49704.5,
            "unit": "ns/op",
            "extra": "24157 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24157 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24157 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "aaa0b7c49f34b675d65719dcc014c6868c4c31eb",
          "message": "chore(deps): update github/codeql-action action to v4.39.4 (#164)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-20T13:01:47Z",
          "url": "https://github.com/moov-io/signedxml/commit/aaa0b7c49f34b675d65719dcc014c6868c4c31eb"
        },
        "date": 1795355645537,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5419,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "217957 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5419,
            "unit": "ns/op",
            "extra": "217957 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "217957 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "217957 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 16411,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "73120 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 16411,
            "unit": "ns/op",
            "extra": "73120 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "73120 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "73120 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 184064.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6142 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 184064.5,
            "unit": "ns/op",
            "extra": "6142 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6142 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6142 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105504.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105504.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107128,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107128,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1206.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "868756 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1206.5,
            "unit": "ns/op",
            "extra": "868756 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "868756 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "868756 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1246,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "855504 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1246,
            "unit": "ns/op",
            "extra": "855504 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "855504 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "855504 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 842.65,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1408544 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 842.65,
            "unit": "ns/op",
            "extra": "1408544 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1408544 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1408544 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 112546,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 112546,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72394,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16616 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72394,
            "unit": "ns/op",
            "extra": "16616 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16616 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16616 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "aaa0b7c49f34b675d65719dcc014c6868c4c31eb",
          "message": "chore(deps): update github/codeql-action action to v4.39.4 (#164)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-20T13:01:47Z",
          "url": "https://github.com/moov-io/signedxml/commit/aaa0b7c49f34b675d65719dcc014c6868c4c31eb"
        },
        "date": 1795453398933,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3557.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "337798 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3557.5,
            "unit": "ns/op",
            "extra": "337798 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "337798 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "337798 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11498,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "102438 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11498,
            "unit": "ns/op",
            "extra": "102438 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "102438 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "102438 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 123595.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9338 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 123595.5,
            "unit": "ns/op",
            "extra": "9338 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9338 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9338 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70588.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17031 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70588.5,
            "unit": "ns/op",
            "extra": "17031 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17031 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17031 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71363.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16809 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71363.5,
            "unit": "ns/op",
            "extra": "16809 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16809 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16809 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 851.6,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1404864 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 851.6,
            "unit": "ns/op",
            "extra": "1404864 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1404864 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1404864 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 860.35,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1379377 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 860.35,
            "unit": "ns/op",
            "extra": "1379377 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1379377 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1379377 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 693.9,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1723803 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 693.9,
            "unit": "ns/op",
            "extra": "1723803 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1723803 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1723803 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 75759,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15824 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 75759,
            "unit": "ns/op",
            "extra": "15824 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15824 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15824 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49689,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24178 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49689,
            "unit": "ns/op",
            "extra": "24178 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24178 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24178 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "aaa0b7c49f34b675d65719dcc014c6868c4c31eb",
          "message": "chore(deps): update github/codeql-action action to v4.39.4 (#164)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-20T13:01:47Z",
          "url": "https://github.com/moov-io/signedxml/commit/aaa0b7c49f34b675d65719dcc014c6868c4c31eb"
        },
        "date": 1795539031642,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5586.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "210028 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5586.5,
            "unit": "ns/op",
            "extra": "210028 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "210028 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "210028 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 17252,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "69140 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 17252,
            "unit": "ns/op",
            "extra": "69140 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "69140 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "69140 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 186586,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6067 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 186586,
            "unit": "ns/op",
            "extra": "6067 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6067 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6067 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105320,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105320,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 106547.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 106547.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1217,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "867999 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1217,
            "unit": "ns/op",
            "extra": "867999 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "867999 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "867999 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1257,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "850924 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1257,
            "unit": "ns/op",
            "extra": "850924 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "850924 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "850924 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 836.7,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1433931 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 836.7,
            "unit": "ns/op",
            "extra": "1433931 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1433931 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1433931 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 112381.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 112381.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72729,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16512 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72729,
            "unit": "ns/op",
            "extra": "16512 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16512 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16512 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e45d46bddef2cb6dc11e97c385d2070fc2af0dc9",
          "message": "chore(deps): update github/codeql-action action to v4.39.5 (#165)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-24T23:55:37Z",
          "url": "https://github.com/moov-io/signedxml/commit/e45d46bddef2cb6dc11e97c385d2070fc2af0dc9"
        },
        "date": 1795624721735,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4477,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "255546 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4477,
            "unit": "ns/op",
            "extra": "255546 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "255546 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "255546 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 12950,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "92443 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 12950,
            "unit": "ns/op",
            "extra": "92443 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "92443 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "92443 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 158989,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7128 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 158989,
            "unit": "ns/op",
            "extra": "7128 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7128 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7128 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90106.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13280 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90106.5,
            "unit": "ns/op",
            "extra": "13280 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13280 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13280 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91368.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91368.5,
            "unit": "ns/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13130 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 960.65,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1249671 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 960.65,
            "unit": "ns/op",
            "extra": "1249671 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1249671 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1249671 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 974.9,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1233210 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 974.9,
            "unit": "ns/op",
            "extra": "1233210 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1233210 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1233210 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 657.4,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1846468 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 657.4,
            "unit": "ns/op",
            "extra": "1846468 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1846468 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1846468 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96722.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12391 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96722.5,
            "unit": "ns/op",
            "extra": "12391 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12391 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12391 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 60130,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19906 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 60130,
            "unit": "ns/op",
            "extra": "19906 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19906 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19906 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e45d46bddef2cb6dc11e97c385d2070fc2af0dc9",
          "message": "chore(deps): update github/codeql-action action to v4.39.5 (#165)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-24T23:55:37Z",
          "url": "https://github.com/moov-io/signedxml/commit/e45d46bddef2cb6dc11e97c385d2070fc2af0dc9"
        },
        "date": 1795709496690,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3652,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "329323 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3652,
            "unit": "ns/op",
            "extra": "329323 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "329323 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "329323 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11712,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "101290 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11712,
            "unit": "ns/op",
            "extra": "101290 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "101290 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "101290 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 124625,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9332 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 124625,
            "unit": "ns/op",
            "extra": "9332 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9332 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9332 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70624.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17028 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70624.5,
            "unit": "ns/op",
            "extra": "17028 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17028 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17028 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71424.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16807 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71424.5,
            "unit": "ns/op",
            "extra": "16807 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16807 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16807 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 863.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1394865 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 863.5,
            "unit": "ns/op",
            "extra": "1394865 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1394865 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1394865 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 871.15,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1361452 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 871.15,
            "unit": "ns/op",
            "extra": "1361452 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1361452 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1361452 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 702.15,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1663718 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 702.15,
            "unit": "ns/op",
            "extra": "1663718 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1663718 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1663718 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 76300,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15771 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 76300,
            "unit": "ns/op",
            "extra": "15771 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15771 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15771 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 50612.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "23685 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 50612.5,
            "unit": "ns/op",
            "extra": "23685 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "23685 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "23685 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e45d46bddef2cb6dc11e97c385d2070fc2af0dc9",
          "message": "chore(deps): update github/codeql-action action to v4.39.5 (#165)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-24T23:55:37Z",
          "url": "https://github.com/moov-io/signedxml/commit/e45d46bddef2cb6dc11e97c385d2070fc2af0dc9"
        },
        "date": 1795795079333,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5514.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "213847 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5514.5,
            "unit": "ns/op",
            "extra": "213847 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "213847 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "213847 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15664,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "76150 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15664,
            "unit": "ns/op",
            "extra": "76150 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "76150 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "76150 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 164276,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7021 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 164276,
            "unit": "ns/op",
            "extra": "7021 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7021 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7021 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 91533.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13101 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 91533.5,
            "unit": "ns/op",
            "extra": "13101 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13101 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13101 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 92859,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "12926 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 92859,
            "unit": "ns/op",
            "extra": "12926 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "12926 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "12926 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1090.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "991752 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1090.5,
            "unit": "ns/op",
            "extra": "991752 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "991752 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "991752 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1101.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "989365 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1101.5,
            "unit": "ns/op",
            "extra": "989365 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "989365 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "989365 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 851.25,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1420351 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 851.25,
            "unit": "ns/op",
            "extra": "1420351 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1420351 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1420351 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 98961,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12120 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 98961,
            "unit": "ns/op",
            "extra": "12120 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12120 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12120 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 64974.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "18434 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 64974.5,
            "unit": "ns/op",
            "extra": "18434 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "18434 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "18434 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e45d46bddef2cb6dc11e97c385d2070fc2af0dc9",
          "message": "chore(deps): update github/codeql-action action to v4.39.5 (#165)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-24T23:55:37Z",
          "url": "https://github.com/moov-io/signedxml/commit/e45d46bddef2cb6dc11e97c385d2070fc2af0dc9"
        },
        "date": 1795877649912,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3572.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "338431 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3572.5,
            "unit": "ns/op",
            "extra": "338431 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "338431 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "338431 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11504,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "102879 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11504,
            "unit": "ns/op",
            "extra": "102879 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "102879 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "102879 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 123604.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9355 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 123604.5,
            "unit": "ns/op",
            "extra": "9355 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9355 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9355 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70256.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17068 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70256.5,
            "unit": "ns/op",
            "extra": "17068 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17068 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17068 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71241.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16842 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71241.5,
            "unit": "ns/op",
            "extra": "16842 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16842 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16842 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 867.7,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1380852 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 867.7,
            "unit": "ns/op",
            "extra": "1380852 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1380852 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1380852 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 858.65,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1401340 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 858.65,
            "unit": "ns/op",
            "extra": "1401340 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1401340 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1401340 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 702.6,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1691578 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 702.6,
            "unit": "ns/op",
            "extra": "1691578 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1691578 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1691578 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 75593.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15880 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 75593.5,
            "unit": "ns/op",
            "extra": "15880 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15880 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15880 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49743,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24160 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49743,
            "unit": "ns/op",
            "extra": "24160 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24160 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24160 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e45d46bddef2cb6dc11e97c385d2070fc2af0dc9",
          "message": "chore(deps): update github/codeql-action action to v4.39.5 (#165)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-24T23:55:37Z",
          "url": "https://github.com/moov-io/signedxml/commit/e45d46bddef2cb6dc11e97c385d2070fc2af0dc9"
        },
        "date": 1795963987296,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5427,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "216088 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5427,
            "unit": "ns/op",
            "extra": "216088 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "216088 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "216088 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 16445.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "72133 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 16445.5,
            "unit": "ns/op",
            "extra": "72133 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "72133 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "72133 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 183742.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 183742.5,
            "unit": "ns/op",
            "extra": "6194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105426,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105426,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 106703,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 106703,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1191,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "881133 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1191,
            "unit": "ns/op",
            "extra": "881133 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "881133 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "881133 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1229,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "870250 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1229,
            "unit": "ns/op",
            "extra": "870250 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "870250 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "870250 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 824.15,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1476220 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 824.15,
            "unit": "ns/op",
            "extra": "1476220 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1476220 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1476220 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 113062,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 113062,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72640,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16477 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72640,
            "unit": "ns/op",
            "extra": "16477 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16477 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16477 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e45d46bddef2cb6dc11e97c385d2070fc2af0dc9",
          "message": "chore(deps): update github/codeql-action action to v4.39.5 (#165)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-24T23:55:37Z",
          "url": "https://github.com/moov-io/signedxml/commit/e45d46bddef2cb6dc11e97c385d2070fc2af0dc9"
        },
        "date": 1796061647338,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4913,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "238491 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4913,
            "unit": "ns/op",
            "extra": "238491 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "238491 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "238491 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14266,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "84020 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14266,
            "unit": "ns/op",
            "extra": "84020 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "84020 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "84020 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 160220,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7028 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 160220,
            "unit": "ns/op",
            "extra": "7028 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7028 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7028 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90731,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13231 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90731,
            "unit": "ns/op",
            "extra": "13231 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13231 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13231 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91345.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13143 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91345.5,
            "unit": "ns/op",
            "extra": "13143 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13143 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13143 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 969.3,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1240004 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 969.3,
            "unit": "ns/op",
            "extra": "1240004 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1240004 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1240004 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 981.3,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1226251 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 981.3,
            "unit": "ns/op",
            "extra": "1226251 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1226251 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1226251 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 677.8,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1783598 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 677.8,
            "unit": "ns/op",
            "extra": "1783598 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1783598 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1783598 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96264,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12410 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96264,
            "unit": "ns/op",
            "extra": "12410 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12410 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12410 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59955.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19938 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59955.5,
            "unit": "ns/op",
            "extra": "19938 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19938 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19938 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "e45d46bddef2cb6dc11e97c385d2070fc2af0dc9",
          "message": "chore(deps): update github/codeql-action action to v4.39.5 (#165)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-11-24T23:55:37Z",
          "url": "https://github.com/moov-io/signedxml/commit/e45d46bddef2cb6dc11e97c385d2070fc2af0dc9"
        },
        "date": 1796172818904,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3612,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "328254 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3612,
            "unit": "ns/op",
            "extra": "328254 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "328254 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "328254 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11466,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "104317 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11466,
            "unit": "ns/op",
            "extra": "104317 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "104317 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "104317 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 124230,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9289 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 124230,
            "unit": "ns/op",
            "extra": "9289 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9289 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9289 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70517.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17014 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70517.5,
            "unit": "ns/op",
            "extra": "17014 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17014 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17014 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71427.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16808 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71427.5,
            "unit": "ns/op",
            "extra": "16808 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16808 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16808 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 857.2,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1410956 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 857.2,
            "unit": "ns/op",
            "extra": "1410956 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1410956 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1410956 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 861.1,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1387380 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 861.1,
            "unit": "ns/op",
            "extra": "1387380 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1387380 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1387380 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 705.35,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1690626 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 705.35,
            "unit": "ns/op",
            "extra": "1690626 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1690626 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1690626 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 76089,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15781 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 76089,
            "unit": "ns/op",
            "extra": "15781 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15781 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15781 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49733.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24073 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49733.5,
            "unit": "ns/op",
            "extra": "24073 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24073 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24073 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "120951+adamdecaf@users.noreply.github.com"
          },
          "committer": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "120951+adamdecaf@users.noreply.github.com"
          },
          "id": "dde79ca7e93530b9e09db3e1b979ce2e3125ab63",
          "message": "Update the Go dependencies and tidy go.mod",
          "timestamp": "2026-12-02T18:57:20Z",
          "url": "https://github.com/moov-io/signedxml/commit/dde79ca7e93530b9e09db3e1b979ce2e3125ab63"
        },
        "date": 1796277720231,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3631,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "333447 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3631,
            "unit": "ns/op",
            "extra": "333447 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "333447 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "333447 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11702,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "101401 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11702,
            "unit": "ns/op",
            "extra": "101401 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "101401 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "101401 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 124149,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9378 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 124149,
            "unit": "ns/op",
            "extra": "9378 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9378 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9378 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70689.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "16948 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70689.5,
            "unit": "ns/op",
            "extra": "16948 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "16948 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "16948 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71503,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16758 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71503,
            "unit": "ns/op",
            "extra": "16758 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16758 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16758 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 854.8,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1415565 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 854.8,
            "unit": "ns/op",
            "extra": "1415565 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1415565 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1415565 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 860.7,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1408809 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 860.7,
            "unit": "ns/op",
            "extra": "1408809 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1408809 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1408809 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 710.4,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1673575 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 710.4,
            "unit": "ns/op",
            "extra": "1673575 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1673575 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1673575 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 75972,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15808 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 75972,
            "unit": "ns/op",
            "extra": "15808 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15808 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15808 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49845.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "23978 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49845.5,
            "unit": "ns/op",
            "extra": "23978 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "23978 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "23978 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "120951+adamdecaf@users.noreply.github.com"
          },
          "committer": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "120951+adamdecaf@users.noreply.github.com"
          },
          "id": "dde79ca7e93530b9e09db3e1b979ce2e3125ab63",
          "message": "Update the Go dependencies and tidy go.mod",
          "timestamp": "2026-12-02T18:57:20Z",
          "url": "https://github.com/moov-io/signedxml/commit/dde79ca7e93530b9e09db3e1b979ce2e3125ab63"
        },
        "date": 1796366556396,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5113,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "224734 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5113,
            "unit": "ns/op",
            "extra": "224734 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "224734 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "224734 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 14157,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "85264 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 14157,
            "unit": "ns/op",
            "extra": "85264 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "85264 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "85264 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 179642.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6426 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 179642.5,
            "unit": "ns/op",
            "extra": "6426 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6426 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6426 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 103741.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 103741.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 105092,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 105092,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1023.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1023.5,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1065,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1065,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 819,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1471516 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 819,
            "unit": "ns/op",
            "extra": "1471516 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1471516 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1471516 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 111018,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 111018,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 71198.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16855 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 71198.5,
            "unit": "ns/op",
            "extra": "16855 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16855 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16855 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f057942f9bc631e98684b2b20fbbb118e918eda2",
          "message": "fix(deps): update module golang.org/x/crypto to v0.60.0 (#166)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-04T23:30:23Z",
          "url": "https://github.com/moov-io/signedxml/commit/f057942f9bc631e98684b2b20fbbb118e918eda2"
        },
        "date": 1796482905696,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3587,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "332070 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3587,
            "unit": "ns/op",
            "extra": "332070 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "332070 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "332070 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11739,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "104258 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11739,
            "unit": "ns/op",
            "extra": "104258 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "104258 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "104258 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 124975,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9272 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 124975,
            "unit": "ns/op",
            "extra": "9272 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9272 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9272 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 71207.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "16855 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 71207.5,
            "unit": "ns/op",
            "extra": "16855 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "16855 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "16855 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 72015.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16657 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 72015.5,
            "unit": "ns/op",
            "extra": "16657 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16657 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16657 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 863.3,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1373820 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 863.3,
            "unit": "ns/op",
            "extra": "1373820 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1373820 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1373820 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 878.05,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1374060 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 878.05,
            "unit": "ns/op",
            "extra": "1374060 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1374060 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1374060 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 705,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1718300 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 705,
            "unit": "ns/op",
            "extra": "1718300 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1718300 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1718300 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 76428,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15740 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 76428,
            "unit": "ns/op",
            "extra": "15740 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15740 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15740 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 50257,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "23953 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 50257,
            "unit": "ns/op",
            "extra": "23953 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "23953 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "23953 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f057942f9bc631e98684b2b20fbbb118e918eda2",
          "message": "fix(deps): update module golang.org/x/crypto to v0.60.0 (#166)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-04T23:30:23Z",
          "url": "https://github.com/moov-io/signedxml/commit/f057942f9bc631e98684b2b20fbbb118e918eda2"
        },
        "date": 1796569242551,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5238,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "224338 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5238,
            "unit": "ns/op",
            "extra": "224338 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "224338 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "224338 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 16387,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "72814 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 16387,
            "unit": "ns/op",
            "extra": "72814 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "72814 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "72814 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 183222.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6181 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 183222.5,
            "unit": "ns/op",
            "extra": "6181 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6181 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6181 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105490.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105490.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 106627,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 106627,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1195.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "886851 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1195.5,
            "unit": "ns/op",
            "extra": "886851 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "886851 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "886851 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1243.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "873684 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1243.5,
            "unit": "ns/op",
            "extra": "873684 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "873684 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "873684 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 826.95,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1438980 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 826.95,
            "unit": "ns/op",
            "extra": "1438980 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1438980 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1438980 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 111982.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 111982.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 72209.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16614 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 72209.5,
            "unit": "ns/op",
            "extra": "16614 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16614 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16614 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f057942f9bc631e98684b2b20fbbb118e918eda2",
          "message": "fix(deps): update module golang.org/x/crypto to v0.60.0 (#166)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-04T23:30:23Z",
          "url": "https://github.com/moov-io/signedxml/commit/f057942f9bc631e98684b2b20fbbb118e918eda2"
        },
        "date": 1796666756977,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4404.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "267172 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4404.5,
            "unit": "ns/op",
            "extra": "267172 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "267172 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "267172 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 12752,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "94476 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 12752,
            "unit": "ns/op",
            "extra": "94476 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "94476 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "94476 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 158542,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7176 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 158542,
            "unit": "ns/op",
            "extra": "7176 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7176 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7176 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90150,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13279 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90150,
            "unit": "ns/op",
            "extra": "13279 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13279 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13279 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91560,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13117 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91560,
            "unit": "ns/op",
            "extra": "13117 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13117 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13117 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 960.45,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1252101 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 960.45,
            "unit": "ns/op",
            "extra": "1252101 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1252101 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1252101 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 972,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1231272 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 972,
            "unit": "ns/op",
            "extra": "1231272 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1231272 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1231272 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 671.9,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1802196 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 671.9,
            "unit": "ns/op",
            "extra": "1802196 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1802196 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1802196 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96762.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12396 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96762.5,
            "unit": "ns/op",
            "extra": "12396 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12396 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12396 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 60286.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "19882 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 60286.5,
            "unit": "ns/op",
            "extra": "19882 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "19882 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "19882 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "bdec0a282ef45272b451342c4af77dc0c57646b0",
          "message": "chore(deps): update go toolchain directive to v1.27.5 (#169)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-08T17:13:58Z",
          "url": "https://github.com/moov-io/signedxml/commit/bdec0a282ef45272b451342c4af77dc0c57646b0"
        },
        "date": 1796751411215,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3451.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "330302 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3451.5,
            "unit": "ns/op",
            "extra": "330302 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "330302 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "330302 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 10810,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "111447 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 10810,
            "unit": "ns/op",
            "extra": "111447 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "111447 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "111447 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 115721,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9778 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 115721,
            "unit": "ns/op",
            "extra": "9778 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9778 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9778 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 65748,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "18213 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 65748,
            "unit": "ns/op",
            "extra": "18213 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "18213 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "18213 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 66706,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "17959 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 66706,
            "unit": "ns/op",
            "extra": "17959 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "17959 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "17959 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 797.9,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1491378 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 797.9,
            "unit": "ns/op",
            "extra": "1491378 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1491378 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1491378 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 810.35,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1486341 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 810.35,
            "unit": "ns/op",
            "extra": "1486341 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1486341 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1486341 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 641.55,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1841271 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 641.55,
            "unit": "ns/op",
            "extra": "1841271 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1841271 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1841271 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 70803,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "16944 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 70803,
            "unit": "ns/op",
            "extra": "16944 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "16944 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "16944 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 46344,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "25891 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 46344,
            "unit": "ns/op",
            "extra": "25891 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "25891 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "25891 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Allison Piovani",
            "username": "piovani",
            "email": "apiovani25@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "842d8a14081f4b37d6fe2d57c1111f6755c15990",
          "message": "fix: compute reference digests in the element's namespace context (#170)\n\n* fix: compute reference digests in the element's namespace context\n\n* fix: keep the element's own namespace and xml attributes in C14N 1.0 digests\n\n* fix: return inherited namespaces and reject extra c14n\n\nCopy ancestor xmlns* and xml:* onto the ValidateReferences fragment so\nSOAP Body prefixes stay bound. Inclusive C14N uses the in-scope\nnamespace cap. A second c14n transform is an error.\n\n* fix: omit unsigned xml:* from exclusive C14N fragments\n\nValidateReferences still copies ancestor xmlns onto returned references.\nInclusive C14N 1.0 also copies xml:*. Exclusive C14N does not\nauthenticate inherited xml:*, so those attributes stay off the fragment.\n\n* fix: omit comments from #id WithComments reference digests\n\nXML DSig same-document \"\" and bare-name #id URIs omit comments before\ntransforms. WithComments c14n of that node-set must not put original\ncomments into DigestValue. Standalone ProcessElement is unchanged.\n\n* fix: authenticate exclusive C14N fragment namespaces\n\nExclusive C14N now renders an inherited default namespace on unprefixed\nelements, so the digest covers it. ValidateReferences copies only\nutilized prefixes, PrefixList tokens, and that default namespace onto\nexclusive fragments. Unused ancestor prefixes stay off. stripComments\nfilters each Child slice in one pass.\n\n* fix: omit reserved xmlns:xml from inherited namespace copies\n\nCanonical XML never emits the xml prefix binding. Copying it onto a\nfragment made goxmldsig retain it and changed digests versus\nconforming producers.\n\n* fix: keep xml namespace URI for exclusive C14N attribute order\n\nCanonical XML never emits xmlns:xml, but exclusive attribute sorting\nuses the XML namespace URI so xml:* attributes follow unprefixed ones.\n\n* fix: sort unprefixed exclusive C14N attributes with empty URI\n\nInherited default namespace must not become the sort URI for\nunprefixed attributes. Canonical XML orders those attributes first.\n\n* fix: apply Reference transforms in declared order\n\nC14N still uses ProcessElement so inherited namespaces stay in\nthe digest. A later custom transform now sees that canonical form\ninstead of running first.\n\n* fix: treat missing Signature as enveloped-signature no-op\n\nAfter fragment C14N the working document may not contain the\nsibling Signature. XML DSig leaves the node-set unchanged then.\n\n---------\n\nCo-authored-by: Adam Shannon <adamkshannon@gmail.com>",
          "timestamp": "2026-12-09T02:35:33Z",
          "url": "https://github.com/moov-io/signedxml/commit/842d8a14081f4b37d6fe2d57c1111f6755c15990"
        },
        "date": 1796845864335,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3974.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "299377 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3974.5,
            "unit": "ns/op",
            "extra": "299377 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "299377 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "299377 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11185,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "106330 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11185,
            "unit": "ns/op",
            "extra": "106330 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "106330 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "106330 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 125542,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9300 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 125542,
            "unit": "ns/op",
            "extra": "9300 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9300 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9300 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70766.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17005 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70766.5,
            "unit": "ns/op",
            "extra": "17005 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17005 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17005 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71650,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16768 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71650,
            "unit": "ns/op",
            "extra": "16768 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16768 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16768 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 886.15,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1344558 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 886.15,
            "unit": "ns/op",
            "extra": "1344558 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1344558 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1344558 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 883.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1392585 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 883.5,
            "unit": "ns/op",
            "extra": "1392585 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1392585 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1392585 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 743.65,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1609063 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 743.65,
            "unit": "ns/op",
            "extra": "1609063 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1609063 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1609063 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 76468.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15712 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 76468.5,
            "unit": "ns/op",
            "extra": "15712 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15712 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15712 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 50035,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24038 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 50035,
            "unit": "ns/op",
            "extra": "24038 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24038 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24038 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c68ac0bffc90703e4f8060ec7ed6c0df939f2e3b",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.9.1 (#173)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-10T19:47:45Z",
          "url": "https://github.com/moov-io/signedxml/commit/c68ac0bffc90703e4f8060ec7ed6c0df939f2e3b"
        },
        "date": 1796939201781,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4290,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "275025 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4290,
            "unit": "ns/op",
            "extra": "275025 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "275025 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "275025 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 12872,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "92826 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 12872,
            "unit": "ns/op",
            "extra": "92826 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "92826 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "92826 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 137249,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "8246 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 137249,
            "unit": "ns/op",
            "extra": "8246 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "8246 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "8246 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 77954.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "15404 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 77954.5,
            "unit": "ns/op",
            "extra": "15404 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "15404 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "15404 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 78725.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "15222 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 78725.5,
            "unit": "ns/op",
            "extra": "15222 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "15222 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "15222 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 929.7,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1293855 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 929.7,
            "unit": "ns/op",
            "extra": "1293855 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1293855 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1293855 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 935.1,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1283984 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 935.1,
            "unit": "ns/op",
            "extra": "1283984 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1283984 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1283984 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 722.85,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1626562 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 722.85,
            "unit": "ns/op",
            "extra": "1626562 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1626562 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1626562 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 83346,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "14355 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 83346,
            "unit": "ns/op",
            "extra": "14355 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "14355 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "14355 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 54798.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "22020 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 54798.5,
            "unit": "ns/op",
            "extra": "22020 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "22020 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "22020 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c68ac0bffc90703e4f8060ec7ed6c0df939f2e3b",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.9.1 (#173)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-10T19:47:45Z",
          "url": "https://github.com/moov-io/signedxml/commit/c68ac0bffc90703e4f8060ec7ed6c0df939f2e3b"
        },
        "date": 1797029118425,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 2830.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "415833 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 2830.5,
            "unit": "ns/op",
            "extra": "415833 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "415833 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "415833 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8533,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "138483 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8533,
            "unit": "ns/op",
            "extra": "138483 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "138483 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "138483 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 105206.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 105206.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 61647,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "19492 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 61647,
            "unit": "ns/op",
            "extra": "19492 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "19492 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "19492 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 62660,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "19173 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 62660,
            "unit": "ns/op",
            "extra": "19173 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "19173 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "19173 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 761.55,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1568560 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 761.55,
            "unit": "ns/op",
            "extra": "1568560 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1568560 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1568560 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 767,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1573550 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 767,
            "unit": "ns/op",
            "extra": "1573550 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1573550 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1573550 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 571.7,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2062534 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 571.7,
            "unit": "ns/op",
            "extra": "2062534 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2062534 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2062534 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 66858,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "18188 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 66858,
            "unit": "ns/op",
            "extra": "18188 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "18188 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "18188 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 42321,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "28429 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 42321,
            "unit": "ns/op",
            "extra": "28429 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "28429 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "28429 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Allison Piovani",
            "username": "piovani",
            "email": "apiovani25@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "a36cd229c5ef86c8764720c25e404e0be8762642",
          "message": "check parse errors in signedxml and xmlenc (#174)",
          "timestamp": "2026-12-12T16:27:46Z",
          "url": "https://github.com/moov-io/signedxml/commit/a36cd229c5ef86c8764720c25e404e0be8762642"
        },
        "date": 1797110752100,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3755.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "320406 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3755.5,
            "unit": "ns/op",
            "extra": "320406 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "320406 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "320406 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11407.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "105148 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11407.5,
            "unit": "ns/op",
            "extra": "105148 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "105148 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "105148 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 127710,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "8970 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 127710,
            "unit": "ns/op",
            "extra": "8970 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "8970 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "8970 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 72970.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "16400 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 72970.5,
            "unit": "ns/op",
            "extra": "16400 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "16400 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "16400 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 73931,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16297 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 73931,
            "unit": "ns/op",
            "extra": "16297 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16297 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16297 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 880.05,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1354098 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 880.05,
            "unit": "ns/op",
            "extra": "1354098 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1354098 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1354098 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 890.1,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1354009 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 890.1,
            "unit": "ns/op",
            "extra": "1354009 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1354009 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1354009 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 686.95,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1719301 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 686.95,
            "unit": "ns/op",
            "extra": "1719301 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1719301 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1719301 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 78254,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15315 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 78254,
            "unit": "ns/op",
            "extra": "15315 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15315 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15315 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 51550.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "23329 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 51550.5,
            "unit": "ns/op",
            "extra": "23329 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "23329 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "23329 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Allison Piovani",
            "username": "piovani",
            "email": "apiovani25@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "a36cd229c5ef86c8764720c25e404e0be8762642",
          "message": "check parse errors in signedxml and xmlenc (#174)",
          "timestamp": "2026-12-12T16:27:46Z",
          "url": "https://github.com/moov-io/signedxml/commit/a36cd229c5ef86c8764720c25e404e0be8762642"
        },
        "date": 1797194714319,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4573,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "258127 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4573,
            "unit": "ns/op",
            "extra": "258127 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "258127 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "258127 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 12688,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "93813 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 12688,
            "unit": "ns/op",
            "extra": "93813 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "93813 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "93813 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 157123.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7221 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 157123.5,
            "unit": "ns/op",
            "extra": "7221 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7221 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7221 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90144.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13292 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90144.5,
            "unit": "ns/op",
            "extra": "13292 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13292 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13292 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91372.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13141 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91372.5,
            "unit": "ns/op",
            "extra": "13141 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13141 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13141 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 961.2,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1250880 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 961.2,
            "unit": "ns/op",
            "extra": "1250880 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1250880 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1250880 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 990.95,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1210626 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 990.95,
            "unit": "ns/op",
            "extra": "1210626 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1210626 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1210626 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 675.8,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1798064 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 675.8,
            "unit": "ns/op",
            "extra": "1798064 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1798064 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1798064 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96718.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12440 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96718.5,
            "unit": "ns/op",
            "extra": "12440 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12440 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12440 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59875,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20018 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59875,
            "unit": "ns/op",
            "extra": "20018 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20018 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20018 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Allison Piovani",
            "username": "piovani",
            "email": "apiovani25@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "a36cd229c5ef86c8764720c25e404e0be8762642",
          "message": "check parse errors in signedxml and xmlenc (#174)",
          "timestamp": "2026-12-12T16:27:46Z",
          "url": "https://github.com/moov-io/signedxml/commit/a36cd229c5ef86c8764720c25e404e0be8762642"
        },
        "date": 1797293320868,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3569.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "329631 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3569.5,
            "unit": "ns/op",
            "extra": "329631 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "329631 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "329631 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11036.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "107380 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11036.5,
            "unit": "ns/op",
            "extra": "107380 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "107380 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "107380 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 122304.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9483 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 122304.5,
            "unit": "ns/op",
            "extra": "9483 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9483 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9483 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70008,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17082 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70008,
            "unit": "ns/op",
            "extra": "17082 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17082 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17082 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71122.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16893 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71122.5,
            "unit": "ns/op",
            "extra": "16893 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16893 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16893 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 859.4,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1398361 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 859.4,
            "unit": "ns/op",
            "extra": "1398361 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1398361 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1398361 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 867.25,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1387779 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 867.25,
            "unit": "ns/op",
            "extra": "1387779 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1387779 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1387779 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 707.2,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1660564 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 707.2,
            "unit": "ns/op",
            "extra": "1660564 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1660564 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1660564 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 75733,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15819 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 75733,
            "unit": "ns/op",
            "extra": "15819 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15819 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15819 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49799.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "23991 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49799.5,
            "unit": "ns/op",
            "extra": "23991 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "23991 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "23991 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9a4af539de147e762a12a09d64f91a8eb6936994",
          "message": "fix(deps): update all (#176)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-16T01:00:23Z",
          "url": "https://github.com/moov-io/signedxml/commit/9a4af539de147e762a12a09d64f91a8eb6936994"
        },
        "date": 1797385809908,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3519,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "325426 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3519,
            "unit": "ns/op",
            "extra": "325426 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "325426 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "325426 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11030.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "108025 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11030.5,
            "unit": "ns/op",
            "extra": "108025 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "108025 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "108025 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 121943.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9403 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 121943.5,
            "unit": "ns/op",
            "extra": "9403 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9403 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9403 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70009,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17131 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70009,
            "unit": "ns/op",
            "extra": "17131 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17131 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17131 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 70881,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16926 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 70881,
            "unit": "ns/op",
            "extra": "16926 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16926 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16926 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 856.95,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1400695 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 856.95,
            "unit": "ns/op",
            "extra": "1400695 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1400695 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1400695 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 867.1,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1386990 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 867.1,
            "unit": "ns/op",
            "extra": "1386990 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1386990 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1386990 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 707.3,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1743512 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 707.3,
            "unit": "ns/op",
            "extra": "1743512 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1743512 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1743512 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 75136,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15966 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 75136,
            "unit": "ns/op",
            "extra": "15966 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15966 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15966 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49424.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24394 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49424.5,
            "unit": "ns/op",
            "extra": "24394 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24394 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24394 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "53a403ff1ee7af1bb5d42c4a9645c8c14122690e",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.13.0 (#177)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-16T10:16:36Z",
          "url": "https://github.com/moov-io/signedxml/commit/53a403ff1ee7af1bb5d42c4a9645c8c14122690e"
        },
        "date": 1797438964700,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3251.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "365289 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3251.5,
            "unit": "ns/op",
            "extra": "365289 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "365289 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "365289 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 9062.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "132261 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 9062.5,
            "unit": "ns/op",
            "extra": "132261 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "132261 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "132261 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 108271.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 108271.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 63485.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "18848 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 63485.5,
            "unit": "ns/op",
            "extra": "18848 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "18848 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "18848 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 63832.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "18864 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 63832.5,
            "unit": "ns/op",
            "extra": "18864 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "18864 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "18864 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 770,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1561550 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 770,
            "unit": "ns/op",
            "extra": "1561550 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1561550 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1561550 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 777.25,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1549346 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 777.25,
            "unit": "ns/op",
            "extra": "1549346 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1549346 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1549346 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 576.2,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2077652 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 576.2,
            "unit": "ns/op",
            "extra": "2077652 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2077652 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2077652 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 66471,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "18020 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 66471,
            "unit": "ns/op",
            "extra": "18020 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "18020 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "18020 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 43956,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "27682 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 43956,
            "unit": "ns/op",
            "extra": "27682 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "27682 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "27682 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "53a403ff1ee7af1bb5d42c4a9645c8c14122690e",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.13.0 (#177)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-16T10:16:36Z",
          "url": "https://github.com/moov-io/signedxml/commit/53a403ff1ee7af1bb5d42c4a9645c8c14122690e"
        },
        "date": 1797509642932,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4733.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "249646 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4733.5,
            "unit": "ns/op",
            "extra": "249646 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "249646 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "249646 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 13162,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "91771 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 13162,
            "unit": "ns/op",
            "extra": "91771 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "91771 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "91771 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 159663.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7134 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 159663.5,
            "unit": "ns/op",
            "extra": "7134 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7134 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7134 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90274.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13275 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90274.5,
            "unit": "ns/op",
            "extra": "13275 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13275 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13275 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 92776,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13072 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 92776,
            "unit": "ns/op",
            "extra": "13072 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13072 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13072 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 980.65,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1224140 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 980.65,
            "unit": "ns/op",
            "extra": "1224140 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1224140 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1224140 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1012,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1012,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 666.65,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1800290 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 666.65,
            "unit": "ns/op",
            "extra": "1800290 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1800290 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1800290 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96877.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12378 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96877.5,
            "unit": "ns/op",
            "extra": "12378 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12378 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12378 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59912.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20010 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59912.5,
            "unit": "ns/op",
            "extra": "20010 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20010 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20010 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "80aeaffcb369f635ea7feadb2b6c30b8bc8362ae",
          "message": "fix: don't return references when signature validation fails (#181)\n\nValidateReferences returned the references together with the error when the signature check failed. It now returns nil references on any error. The returned references are only valid when err is nil, so callers should always check err.\n\nCo-authored-by: Adam Shannon <120951+adamdecaf@users.noreply.github.com>",
          "timestamp": "2026-12-17T19:31:49Z",
          "url": "https://github.com/moov-io/signedxml/commit/80aeaffcb369f635ea7feadb2b6c30b8bc8362ae"
        },
        "date": 1797594788202,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4379.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "261075 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4379.5,
            "unit": "ns/op",
            "extra": "261075 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "261075 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "261075 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 12363.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "96378 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 12363.5,
            "unit": "ns/op",
            "extra": "96378 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "96378 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "96378 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 155880,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7210 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 155880,
            "unit": "ns/op",
            "extra": "7210 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7210 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7210 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 90000,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "13316 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 90000,
            "unit": "ns/op",
            "extra": "13316 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "13316 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "13316 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 91219.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "13141 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 91219.5,
            "unit": "ns/op",
            "extra": "13141 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "13141 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "13141 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 956.6,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1254428 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 956.6,
            "unit": "ns/op",
            "extra": "1254428 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1254428 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1254428 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 982.45,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1220282 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 982.45,
            "unit": "ns/op",
            "extra": "1220282 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1220282 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1220282 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 650.3,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1826032 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 650.3,
            "unit": "ns/op",
            "extra": "1826032 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1826032 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1826032 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 96253.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "12484 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 96253.5,
            "unit": "ns/op",
            "extra": "12484 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "12484 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "12484 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 59199.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20164 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 59199.5,
            "unit": "ns/op",
            "extra": "20164 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20164 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20164 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "80aeaffcb369f635ea7feadb2b6c30b8bc8362ae",
          "message": "fix: don't return references when signature validation fails (#181)\n\nValidateReferences returned the references together with the error when the signature check failed. It now returns nil references on any error. The returned references are only valid when err is nil, so callers should always check err.\n\nCo-authored-by: Adam Shannon <120951+adamdecaf@users.noreply.github.com>",
          "timestamp": "2026-12-17T19:31:49Z",
          "url": "https://github.com/moov-io/signedxml/commit/80aeaffcb369f635ea7feadb2b6c30b8bc8362ae"
        },
        "date": 1797679267257,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3425.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "356953 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3425.5,
            "unit": "ns/op",
            "extra": "356953 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "356953 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "356953 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 10376,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "116253 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 10376,
            "unit": "ns/op",
            "extra": "116253 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "116253 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "116253 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 114041,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 114041,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 65093,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "18393 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 65093,
            "unit": "ns/op",
            "extra": "18393 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "18393 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "18393 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 65867,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "18194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 65867,
            "unit": "ns/op",
            "extra": "18194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "18194 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "18194 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 798.3,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1538179 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 798.3,
            "unit": "ns/op",
            "extra": "1538179 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1538179 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1538179 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 802.45,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1494304 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 802.45,
            "unit": "ns/op",
            "extra": "1494304 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1494304 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1494304 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 667.65,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1782704 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 667.65,
            "unit": "ns/op",
            "extra": "1782704 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1782704 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1782704 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 70090.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "17128 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 70090.5,
            "unit": "ns/op",
            "extra": "17128 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "17128 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "17128 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 45821.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "26176 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 45821.5,
            "unit": "ns/op",
            "extra": "26176 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "26176 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "26176 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Adam Shannon",
            "username": "adamdecaf",
            "email": "adamkshannon@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "80aeaffcb369f635ea7feadb2b6c30b8bc8362ae",
          "message": "fix: don't return references when signature validation fails (#181)\n\nValidateReferences returned the references together with the error when the signature check failed. It now returns nil references on any error. The returned references are only valid when err is nil, so callers should always check err.\n\nCo-authored-by: Adam Shannon <120951+adamdecaf@users.noreply.github.com>",
          "timestamp": "2026-12-17T19:31:49Z",
          "url": "https://github.com/moov-io/signedxml/commit/80aeaffcb369f635ea7feadb2b6c30b8bc8362ae"
        },
        "date": 1797766175132,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3527.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "343963 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3527.5,
            "unit": "ns/op",
            "extra": "343963 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "343963 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "343963 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 10972.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "107181 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 10972.5,
            "unit": "ns/op",
            "extra": "107181 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "107181 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "107181 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 121681,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9465 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 121681,
            "unit": "ns/op",
            "extra": "9465 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9465 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9465 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 69886,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17176 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 69886,
            "unit": "ns/op",
            "extra": "17176 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17176 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17176 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 70734.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16968 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 70734.5,
            "unit": "ns/op",
            "extra": "16968 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16968 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16968 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 844.25,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1418571 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 844.25,
            "unit": "ns/op",
            "extra": "1418571 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1418571 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1418571 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 871.85,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1378051 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 871.85,
            "unit": "ns/op",
            "extra": "1378051 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1378051 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1378051 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 712.75,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1689295 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 712.75,
            "unit": "ns/op",
            "extra": "1689295 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1689295 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1689295 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 74949,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15960 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 74949,
            "unit": "ns/op",
            "extra": "15960 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15960 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15960 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49055,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24379 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49055,
            "unit": "ns/op",
            "extra": "24379 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24379 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24379 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "dependabot[bot]",
            "username": "dependabot[bot]",
            "email": "49699333+dependabot[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5d48cba1c8dbcc5d2a129600199ebe3544945951",
          "message": "chore(deps): bump the github-actions group with 2 updates (#182)\n\nBumps the github-actions group with 2 updates: [github/codeql-action/init](https://github.com/github/codeql-action) and [github/codeql-action/analyze](https://github.com/github/codeql-action).\n\n\nUpdates `github/codeql-action/init` from 4.39.5 to 4.39.6\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/915412ff23e8b7659517e607487dbeae018f2934...819595899d1cfe1cc8699600736abce75d59edb3)\n\nUpdates `github/codeql-action/analyze` from 4.39.5 to 4.39.6\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/915412ff23e8b7659517e607487dbeae018f2934...819595899d1cfe1cc8699600736abce75d59edb3)\n\n---\nupdated-dependencies:\n- dependency-name: github/codeql-action/init\n  dependency-version: 4.39.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: github-actions\n- dependency-name: github/codeql-action/analyze\n  dependency-version: 4.39.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: github-actions\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-21T12:14:15Z",
          "url": "https://github.com/moov-io/signedxml/commit/5d48cba1c8dbcc5d2a129600199ebe3544945951"
        },
        "date": 1797861524129,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3755.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "318945 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3755.5,
            "unit": "ns/op",
            "extra": "318945 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "318945 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "318945 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 11115,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "106524 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 11115,
            "unit": "ns/op",
            "extra": "106524 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "106524 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "106524 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 122227.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9426 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 122227.5,
            "unit": "ns/op",
            "extra": "9426 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9426 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9426 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70239,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17110 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70239,
            "unit": "ns/op",
            "extra": "17110 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17110 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17110 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 70952.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16922 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 70952.5,
            "unit": "ns/op",
            "extra": "16922 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16922 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16922 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 861.15,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1415283 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 861.15,
            "unit": "ns/op",
            "extra": "1415283 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1415283 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1415283 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 875.1,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1393450 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 875.1,
            "unit": "ns/op",
            "extra": "1393450 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1393450 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1393450 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 726.95,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1674205 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 726.95,
            "unit": "ns/op",
            "extra": "1674205 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1674205 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1674205 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 75475.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15884 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 75475.5,
            "unit": "ns/op",
            "extra": "15884 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15884 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15884 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49518.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24237 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49518.5,
            "unit": "ns/op",
            "extra": "24237 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24237 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24237 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "dependabot[bot]",
            "username": "dependabot[bot]",
            "email": "49699333+dependabot[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5d48cba1c8dbcc5d2a129600199ebe3544945951",
          "message": "chore(deps): bump the github-actions group with 2 updates (#182)\n\nBumps the github-actions group with 2 updates: [github/codeql-action/init](https://github.com/github/codeql-action) and [github/codeql-action/analyze](https://github.com/github/codeql-action).\n\n\nUpdates `github/codeql-action/init` from 4.39.5 to 4.39.6\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/915412ff23e8b7659517e607487dbeae018f2934...819595899d1cfe1cc8699600736abce75d59edb3)\n\nUpdates `github/codeql-action/analyze` from 4.39.5 to 4.39.6\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/915412ff23e8b7659517e607487dbeae018f2934...819595899d1cfe1cc8699600736abce75d59edb3)\n\n---\nupdated-dependencies:\n- dependency-name: github/codeql-action/init\n  dependency-version: 4.39.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: github-actions\n- dependency-name: github/codeql-action/analyze\n  dependency-version: 4.39.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: github-actions\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-21T12:14:15Z",
          "url": "https://github.com/moov-io/signedxml/commit/5d48cba1c8dbcc5d2a129600199ebe3544945951"
        },
        "date": 1797945590513,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3627,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "323432 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3627,
            "unit": "ns/op",
            "extra": "323432 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "323432 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "323432 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 10969.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "108585 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 10969.5,
            "unit": "ns/op",
            "extra": "108585 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "108585 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "108585 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 122095.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "9356 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 122095.5,
            "unit": "ns/op",
            "extra": "9356 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "9356 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "9356 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 70014.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "17137 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 70014.5,
            "unit": "ns/op",
            "extra": "17137 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "17137 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "17137 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 71015,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "16884 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 71015,
            "unit": "ns/op",
            "extra": "16884 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "16884 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "16884 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 861.85,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1392607 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 861.85,
            "unit": "ns/op",
            "extra": "1392607 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1392607 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1392607 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 866.3,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1406437 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 866.3,
            "unit": "ns/op",
            "extra": "1406437 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1406437 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1406437 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 717.75,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1668636 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 717.75,
            "unit": "ns/op",
            "extra": "1668636 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1668636 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1668636 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 75248,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "15940 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 75248,
            "unit": "ns/op",
            "extra": "15940 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "15940 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "15940 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 49386.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "24279 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 49386.5,
            "unit": "ns/op",
            "extra": "24279 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "24279 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "24279 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c56d933270723990a3d3af302b219c37745cee7e",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.15.0 (#183)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-23T01:28:31Z",
          "url": "https://github.com/moov-io/signedxml/commit/c56d933270723990a3d3af302b219c37745cee7e"
        },
        "date": 1798030728996,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3040.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "395924 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3040.5,
            "unit": "ns/op",
            "extra": "395924 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "395924 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "395924 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8807,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "136321 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8807,
            "unit": "ns/op",
            "extra": "136321 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "136321 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "136321 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 107390,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 107390,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 62527.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "19381 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 62527.5,
            "unit": "ns/op",
            "extra": "19381 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "19381 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "19381 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 63673.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "18964 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 63673.5,
            "unit": "ns/op",
            "extra": "18964 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "18964 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "18964 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 771.4,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1549251 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 771.4,
            "unit": "ns/op",
            "extra": "1549251 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1549251 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1549251 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 772.1,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1575372 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 772.1,
            "unit": "ns/op",
            "extra": "1575372 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1575372 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1575372 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 548,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2180929 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 548,
            "unit": "ns/op",
            "extra": "2180929 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2180929 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2180929 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 66522,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "17991 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 66522,
            "unit": "ns/op",
            "extra": "17991 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "17991 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "17991 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 41891,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "28689 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 41891,
            "unit": "ns/op",
            "extra": "28689 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "28689 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "28689 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c56d933270723990a3d3af302b219c37745cee7e",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.15.0 (#183)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-23T01:28:31Z",
          "url": "https://github.com/moov-io/signedxml/commit/c56d933270723990a3d3af302b219c37745cee7e"
        },
        "date": 1798117391216,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5642,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "214939 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5642,
            "unit": "ns/op",
            "extra": "214939 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "214939 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "214939 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 16149.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "72936 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 16149.5,
            "unit": "ns/op",
            "extra": "72936 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "72936 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "72936 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 188421.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6102 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 188421.5,
            "unit": "ns/op",
            "extra": "6102 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6102 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6102 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 105625,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 105625,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 107343,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 107343,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1224,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "842978 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1224,
            "unit": "ns/op",
            "extra": "842978 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "842978 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "842978 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1278.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "838914 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1278.5,
            "unit": "ns/op",
            "extra": "838914 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "838914 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "838914 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 825.5,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1437771 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 825.5,
            "unit": "ns/op",
            "extra": "1437771 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1437771 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1437771 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 116235,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 116235,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 73550,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "16258 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 73550,
            "unit": "ns/op",
            "extra": "16258 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "16258 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "16258 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c56d933270723990a3d3af302b219c37745cee7e",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.15.0 (#183)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-23T01:28:31Z",
          "url": "https://github.com/moov-io/signedxml/commit/c56d933270723990a3d3af302b219c37745cee7e"
        },
        "date": 1798203382428,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 4991,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "238566 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 4991,
            "unit": "ns/op",
            "extra": "238566 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "238566 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "238566 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 13779.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "87013 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 13779.5,
            "unit": "ns/op",
            "extra": "87013 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "87013 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "87013 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 146860.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "7767 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 146860.5,
            "unit": "ns/op",
            "extra": "7767 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "7767 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "7767 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 82992,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "14311 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 82992,
            "unit": "ns/op",
            "extra": "14311 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "14311 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "14311 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 83502.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "14379 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 83502.5,
            "unit": "ns/op",
            "extra": "14379 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "14379 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "14379 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 994.1,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1211839 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 994.1,
            "unit": "ns/op",
            "extra": "1211839 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1211839 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1211839 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1008,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1008,
            "unit": "ns/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1000000 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 757.95,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1587548 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 757.95,
            "unit": "ns/op",
            "extra": "1587548 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1587548 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1587548 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 89890.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "13377 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 89890.5,
            "unit": "ns/op",
            "extra": "13377 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "13377 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "13377 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 58910,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "20320 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 58910,
            "unit": "ns/op",
            "extra": "20320 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "20320 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "20320 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "c56d933270723990a3d3af302b219c37745cee7e",
          "message": "fix(deps): update module github.com/sirosfoundation/go-cryptoutil to v0.15.0 (#183)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-23T01:28:31Z",
          "url": "https://github.com/moov-io/signedxml/commit/c56d933270723990a3d3af302b219c37745cee7e"
        },
        "date": 1798287360365,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3160.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "367836 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3160.5,
            "unit": "ns/op",
            "extra": "367836 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "367836 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "367836 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 9210.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "131791 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 9210.5,
            "unit": "ns/op",
            "extra": "131791 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "131791 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "131791 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 109432.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 109432.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 63350,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "19008 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 63350,
            "unit": "ns/op",
            "extra": "19008 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "19008 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "19008 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 63294.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "18583 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 63294.5,
            "unit": "ns/op",
            "extra": "18583 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "18583 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "18583 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 768.9,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1577197 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 768.9,
            "unit": "ns/op",
            "extra": "1577197 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1577197 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1577197 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 777.6,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1549602 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 777.6,
            "unit": "ns/op",
            "extra": "1549602 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1549602 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1549602 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 565.1,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2145567 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 565.1,
            "unit": "ns/op",
            "extra": "2145567 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2145567 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2145567 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 68051,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "17640 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 68051,
            "unit": "ns/op",
            "extra": "17640 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "17640 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "17640 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 42941,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "27478 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 42941,
            "unit": "ns/op",
            "extra": "27478 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "27478 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "27478 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "renovate[bot]",
            "username": "renovate[bot]",
            "email": "29139614+renovate[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2a8a2d0353148ddb970844fd54faee5713518659",
          "message": "fix(deps): update module github.com/russellhaering/goxmldsig to v1.6.2 (#184)\n\nCo-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-27T05:35:22Z",
          "url": "https://github.com/moov-io/signedxml/commit/2a8a2d0353148ddb970844fd54faee5713518659"
        },
        "date": 1798374613434,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 5509.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "213403 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 5509.5,
            "unit": "ns/op",
            "extra": "213403 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "213403 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "213403 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 15719.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "76363 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 15719.5,
            "unit": "ns/op",
            "extra": "76363 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "76363 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "76363 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 165952,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "6930 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 165952,
            "unit": "ns/op",
            "extra": "6930 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "6930 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "6930 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 92604,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "12942 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 92604,
            "unit": "ns/op",
            "extra": "12942 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "12942 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "12942 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 93909.5,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "12778 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 93909.5,
            "unit": "ns/op",
            "extra": "12778 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "12778 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "12778 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 1099.5,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "960254 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 1099.5,
            "unit": "ns/op",
            "extra": "960254 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "960254 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "960254 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 1113.5,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "960936 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 1113.5,
            "unit": "ns/op",
            "extra": "960936 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "960936 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "960936 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 841.35,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "1421215 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 841.35,
            "unit": "ns/op",
            "extra": "1421215 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "1421215 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "1421215 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 100418.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 100418.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 65508.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "18324 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 65508.5,
            "unit": "ns/op",
            "extra": "18324 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "18324 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "18324 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "dependabot[bot]",
            "username": "dependabot[bot]",
            "email": "49699333+dependabot[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fafa77c20396b0279b4683fcb348b615891bb75e",
          "message": "chore(deps): bump the github-actions group with 2 updates (#185)\n\nBumps the github-actions group with 2 updates: [github/codeql-action/init](https://github.com/github/codeql-action) and [github/codeql-action/analyze](https://github.com/github/codeql-action).\n\n\nUpdates `github/codeql-action/init` from 4.39.6 to 4.39.7\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/819595899d1cfe1cc8699600736abce75d59edb3...536ab0cf61cdc964bbc218ac93b5274e7c297b2c)\n\nUpdates `github/codeql-action/analyze` from 4.39.6 to 4.39.7\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/819595899d1cfe1cc8699600736abce75d59edb3...536ab0cf61cdc964bbc218ac93b5274e7c297b2c)\n\n---\nupdated-dependencies:\n- dependency-name: github/codeql-action/init\n  dependency-version: 4.39.7\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: github-actions\n- dependency-name: github/codeql-action/analyze\n  dependency-version: 4.39.7\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: github-actions\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-28T12:22:07Z",
          "url": "https://github.com/moov-io/signedxml/commit/fafa77c20396b0279b4683fcb348b615891bb75e"
        },
        "date": 1798471199079,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3159,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "382838 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3159,
            "unit": "ns/op",
            "extra": "382838 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "382838 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "382838 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 9255.5,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "133394 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 9255.5,
            "unit": "ns/op",
            "extra": "133394 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "133394 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "133394 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 112086.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 112086.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 63478,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "18900 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 63478,
            "unit": "ns/op",
            "extra": "18900 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "18900 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "18900 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 64713,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "18805 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 64713,
            "unit": "ns/op",
            "extra": "18805 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "18805 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "18805 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 795.25,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1533396 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 795.25,
            "unit": "ns/op",
            "extra": "1533396 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1533396 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1533396 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 783.2,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1526662 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 783.2,
            "unit": "ns/op",
            "extra": "1526662 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1526662 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1526662 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 571.25,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2117876 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 571.25,
            "unit": "ns/op",
            "extra": "2117876 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2117876 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2117876 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 68263.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "17402 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 68263.5,
            "unit": "ns/op",
            "extra": "17402 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "17402 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "17402 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 42938.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "28099 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 42938.5,
            "unit": "ns/op",
            "extra": "28099 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "28099 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "28099 times\n2 procs"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "dependabot[bot]",
            "username": "dependabot[bot]",
            "email": "49699333+dependabot[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "fafa77c20396b0279b4683fcb348b615891bb75e",
          "message": "chore(deps): bump the github-actions group with 2 updates (#185)\n\nBumps the github-actions group with 2 updates: [github/codeql-action/init](https://github.com/github/codeql-action) and [github/codeql-action/analyze](https://github.com/github/codeql-action).\n\n\nUpdates `github/codeql-action/init` from 4.39.6 to 4.39.7\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/819595899d1cfe1cc8699600736abce75d59edb3...536ab0cf61cdc964bbc218ac93b5274e7c297b2c)\n\nUpdates `github/codeql-action/analyze` from 4.39.6 to 4.39.7\n- [Release notes](https://github.com/github/codeql-action/releases)\n- [Changelog](https://github.com/github/codeql-action/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/github/codeql-action/compare/819595899d1cfe1cc8699600736abce75d59edb3...536ab0cf61cdc964bbc218ac93b5274e7c297b2c)\n\n---\nupdated-dependencies:\n- dependency-name: github/codeql-action/init\n  dependency-version: 4.39.7\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: github-actions\n- dependency-name: github/codeql-action/analyze\n  dependency-version: 4.39.7\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: github-actions\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-28T12:22:07Z",
          "url": "https://github.com/moov-io/signedxml/commit/fafa77c20396b0279b4683fcb348b615891bb75e"
        },
        "date": 1798554183095,
        "tool": "go",
        "benches": [
          {
            "name": "BenchmarkEncryptElement",
            "value": 3171.5,
            "unit": "ns/op\t8600 B/op\t23 allocs/op",
            "extra": "379803 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - ns/op",
            "value": 3171.5,
            "unit": "ns/op",
            "extra": "379803 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - B/op",
            "value": 8600,
            "unit": "B/op",
            "extra": "379803 times\n2 procs"
          },
          {
            "name": "BenchmarkEncryptElement - allocs/op",
            "value": 23,
            "unit": "allocs/op",
            "extra": "379803 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement",
            "value": 8874,
            "unit": "ns/op\t10400 B/op\t27 allocs/op",
            "extra": "134487 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - ns/op",
            "value": 8874,
            "unit": "ns/op",
            "extra": "134487 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - B/op",
            "value": 10400,
            "unit": "B/op",
            "extra": "134487 times\n2 procs"
          },
          {
            "name": "BenchmarkDecryptElement - allocs/op",
            "value": 27,
            "unit": "allocs/op",
            "extra": "134487 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt",
            "value": 105258.5,
            "unit": "ns/op\t24176 B/op\t118 allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - ns/op",
            "value": 105258.5,
            "unit": "ns/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - B/op",
            "value": 24176,
            "unit": "B/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519EncryptDecrypt - allocs/op",
            "value": 118,
            "unit": "allocs/op",
            "extra": "10000 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement",
            "value": 60864.5,
            "unit": "ns/op\t1617 B/op\t24 allocs/op",
            "extra": "19837 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - ns/op",
            "value": 60864.5,
            "unit": "ns/op",
            "extra": "19837 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - B/op",
            "value": 1617,
            "unit": "B/op",
            "extra": "19837 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519KeyAgreement - allocs/op",
            "value": 24,
            "unit": "allocs/op",
            "extra": "19837 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey",
            "value": 60421,
            "unit": "ns/op\t3296 B/op\t44 allocs/op",
            "extra": "19923 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - ns/op",
            "value": 60421,
            "unit": "ns/op",
            "extra": "19923 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - B/op",
            "value": 3296,
            "unit": "B/op",
            "extra": "19923 times\n2 procs"
          },
          {
            "name": "BenchmarkX25519WrapKey - allocs/op",
            "value": 44,
            "unit": "allocs/op",
            "extra": "19923 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap",
            "value": 732.55,
            "unit": "ns/op\t736 B/op\t8 allocs/op",
            "extra": "1626134 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - ns/op",
            "value": 732.55,
            "unit": "ns/op",
            "extra": "1626134 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - B/op",
            "value": 736,
            "unit": "B/op",
            "extra": "1626134 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyWrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1626134 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap",
            "value": 739.2,
            "unit": "ns/op\t720 B/op\t8 allocs/op",
            "extra": "1645711 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - ns/op",
            "value": 739.2,
            "unit": "ns/op",
            "extra": "1645711 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - B/op",
            "value": 720,
            "unit": "B/op",
            "extra": "1645711 times\n2 procs"
          },
          {
            "name": "BenchmarkAESKeyUnwrap - allocs/op",
            "value": 8,
            "unit": "allocs/op",
            "extra": "1645711 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt",
            "value": 547.4,
            "unit": "ns/op\t2448 B/op\t4 allocs/op",
            "extra": "2191702 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - ns/op",
            "value": 547.4,
            "unit": "ns/op",
            "extra": "2191702 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - B/op",
            "value": 2448,
            "unit": "B/op",
            "extra": "2191702 times\n2 procs"
          },
          {
            "name": "BenchmarkAESGCMEncrypt - allocs/op",
            "value": 4,
            "unit": "allocs/op",
            "extra": "2191702 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline",
            "value": 62397.5,
            "unit": "ns/op\t13432 B/op\t117 allocs/op",
            "extra": "19338 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - ns/op",
            "value": 62397.5,
            "unit": "ns/op",
            "extra": "19338 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - B/op",
            "value": 13432,
            "unit": "B/op",
            "extra": "19338 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullEncryptionPipeline - allocs/op",
            "value": 117,
            "unit": "allocs/op",
            "extra": "19338 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline",
            "value": 39586.5,
            "unit": "ns/op\t15176 B/op\t205 allocs/op",
            "extra": "30345 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - ns/op",
            "value": 39586.5,
            "unit": "ns/op",
            "extra": "30345 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - B/op",
            "value": 15176,
            "unit": "B/op",
            "extra": "30345 times\n2 procs"
          },
          {
            "name": "BenchmarkW3CFullDecryptionPipeline - allocs/op",
            "value": 205,
            "unit": "allocs/op",
            "extra": "30345 times\n2 procs"
          }
        ]
      }
    ]
  }
}