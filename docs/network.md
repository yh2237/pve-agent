# pve_create_vm のアドレス設定

`pve_create_vm` が cloud-init の `ipconfig0` に入れるアドレスは、設定の `create.network` で決まります。サイト固有の値は pve-agent に組み込んでいません。何も設定しなければ DHCP になります。

## モード

| `mode` | ipconfig0 | 必要な設定 |
|---|---|---|
| `dhcp`（既定） | `ip=dhcp` | なし |
| `explicit` | `ip` 引数の値。無ければエラー | なし（`prefix` を入れると `ip` をプレフィックスなしで渡せる） |
| `vmid_offset` | `base` + VMID を `prefix` の LAN 内で使う | `base`、`prefix` |

どのモードでも、ツールの `ip` 引数がモードより優先されます。`ip` には `dhcp`、`10.0.0.50/22` のような CIDR、`prefix` を設定してあれば `10.0.0.50` のようなアドレスだけを渡せます。

`base` と `prefix` を設定したときの検査:

- `ip` も `base` + VMID も、LAN（`base` を `prefix` でマスクしたネットワーク）の中であること
- ネットワークアドレス、ブロードキャストアドレス、ゲートウェイは使えない
- `gateway` は LAN の中であること

`vmid_offset` では、同じ VMID が別ホストにあると同じアドレスになるため、`ip` を渡さない限り作成を拒否します。

`gateway`、`bridge`、`nameserver`、`searchdomain` は全モード共通です（`dhcp` ではゲートウェイは使いません）。`hosts[].create.network` に書いたキーだけがホストごとに上書きされ、`gateway` を `none` にすると継承したゲートウェイを消せます。

## 例: VMID からアドレスを決める

VMID とアドレスを対応させておくと、VMID を見るだけでアドレスが分かります。たとえば次の規約です。

- LAN `10.0.0.0/22`、ゲートウェイ `10.0.0.1`
- アドレス = `10.0.0.0` + VMID
  - VMID 150 → `10.0.0.150`
  - VMID 310 → `10.0.1.54`（256 を超えた分は次のオクテットに繰り上がる）

```json
"create": {
  "network": {
    "mode": "vmid_offset",
    "base": "10.0.0.0",
    "prefix": 22,
    "gateway": "10.0.0.1",
    "nameserver": "10.0.0.1"
  }
}
```

この設定では、VMID 1 から 1022 のうちゲートウェイ（VMID 1）を除いたものがアドレスに対応します。VMID 1023 以上（たとえば 9000 番台のテンプレート）は LAN の外になるため、作るときは `ip` を渡します。

`base` はネットワークアドレスである必要はありません。`base` を `10.0.0.100`、`prefix` を 24 にすると、VMID 50 は `10.0.0.150` になります。

VMID の範囲を用途ごとに分ける（例: 100 番台は基盤、200 番台はサービス）のも、Proxmox のタグを付けるのも、運用上の約束です。pve-agent はどちらも検査も設定もしません。タグは Proxmox 側で `qm set <vmid> --tags <tag>` のように付けます。
