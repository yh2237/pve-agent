# MCP 中継（mcp_relays）

pve-agent は、設定した SSH ターゲットの localhost で動く Streamable HTTP の MCP サーバーを、`/relay/<name>/mcp` として中継できます。中継するサーバー固有の運用ルールは持ちません。どのターゲットの、どの loopback アドレスへ、どの bearer トークンで、どのツールを許可するかは、すべて設定で決めます。

## 公開パスと認証

- 公開パスは `/<public_url のオリジン>/relay/<name>/mcp` です。
- 認証は `/mcp` と同じです。OAuth のアクセストークン、管理画面で発行した名前付きトークン（PAT）、`allow_static_token_mcp` が true の間は owner auth token を受け付けます。`allow_static_token_mcp` を false にすると owner token は中継パスでも拒否されます。
- 名前付きトークン（PAT）には発行時に許可パスを指定できます。中継だけに使う PAT なら `/relay/<name>/mcp`（または `/relay/*/mcp`）を指定すると `/mcp` では使えなくなります。許可パスの指定方法と検証は [admin.md](admin.md) を参照してください。OAuth のアクセストークンと owner auth token にはパスの制限はありません。
- `public_url` がある場合、Host ヘッダーの検査と `WWW-Authenticate` の `resource_metadata` は中継パス用の URL（`/.well-known/oauth-protected-resource/relay/<name>/mcp`）を返します。そのメタデータの `resource` は `https://<host>/relay/<name>/mcp` です。
- 中継パスも `/mcp` と同じくクロスオリジン保護（CSRF 対策）の対象です。

## 設定

`config.json` のトップレベルに `mcp_relays` を配列で書きます。秘密値は設定ファイルに直接書けません。

| フィールド | 必須 | 内容 |
|---|---|---|
| `name` | 必須 | 中継の名前。公開パスの `/relay/<name>/mcp` に使います。英数字と `_`、`.`、`-` が使えます。重複不可です。 |
| `ssh_target` | 必須 | `ssh.targets` の `name`。このターゲットへ SSH して upstream へ届きます。SSH の鍵と `known_hosts_file` が必要です。 |
| `upstream_address` | 必須 | upstream の `host:port`。SSH ターゲットの loopback（`127.0.0.1`、`::1`、`localhost`）だけを指定できます。 |
| `upstream_path` | 任意 | upstream のパス。既定値は `/mcp` です。クエリやスキームは書けません。 |
| `upstream_token_env` | どちらか必須 | upstream の bearer トークンを読む環境変数名。 |
| `upstream_token_file` | どちらか必須 | upstream の bearer トークンを読む secret file。両方指定した場合は環境変数が優先されます。 |
| `tool_allowlist` | 任意 | 許可するツール名の配列。完全一致と、末尾が `*` の前方一致だけが使えます。省略または空配列は全ツール拒否です。全許可する場合は明示的に `["*"]` を書きます。 |

`config.json` に `upstream_token` や `token` のような秘密値そのものを書くと、読み込み時に拒否されます。`ssh.targets` と同様に、未知のフィールドも拒否されます。

```json
{
  "ssh": {
    "key_file": "/etc/pve-agent/ssh/id_ed25519",
    "known_hosts_file": "/etc/pve-agent/ssh/known_hosts",
    "targets": [
      { "name": "app", "address": "10.0.0.200" }
    ]
  },
  "mcp_relays": [
    {
      "name": "example",
      "ssh_target": "app",
      "upstream_address": "127.0.0.1:8080",
      "upstream_path": "/mcp",
      "upstream_token_env": "PVE_AGENT_RELAY_EXAMPLE_TOKEN",
      "tool_allowlist": ["read_*", "get_status"]
    }
  ]
}
```

## 接続と HTTP 中継

- upstream への接続は、リクエストごとに `internal/remote` の SSH 基盤で SSH ターゲットへ接続し、SSH の `direct-tcpip` チャネルで `upstream_address` へ届けます。ホスト鍵は毎回 `known_hosts_file` で検証し、検証を弱める設定はありません。
- 中継は Streamable HTTP の `POST`、`GET`、`DELETE` を通します。`Accept`、`Content-Type`、`Mcp-Session-Id`、`MCP-Protocol-Version`、`Last-Event-ID` は upstream へ渡し、応答のステータスコードとヘッダー（`Mcp-Session-Id` など）も返します。
- クライアントの `Authorization` は upstream へ転送せず、設定した upstream の bearer トークンに差し替えます。`Cookie` などの不要なリクエストヘッダーは転送しません。
- `text/event-stream` の応答はため込まず、届いた順に flush しながら中継します。SSE の長時間接続は、接続確立時のタイムアウトでは切られません。

## ツールの allowlist

- `tools/list` の応答から、allowlist に一致しないツールを除きます。通常の JSON 応答と SSE 応答のどちらでも絞り込みます。
- `tools/call` で allowlist に一致しないツールを呼ぶと、upstream へ転送せず JSON-RPC エラーを返します。
- `initialize`、`ping`、通知など、ツール呼び出し以外のメソッドはそのまま中継します。
- `tool_allowlist` が空の場合は全ツールを拒否します。全ツールを許可するには `["*"]` を明示してください。

## エラーとログ

upstream への接続失敗などの中継側のエラーは、クライアントには内部詳細を返さず汎用のエラー（`502` など）にします。upstream の bearer トークンはログに出力せず、エラーをログに出す場合もトークン部分は伏せます。
