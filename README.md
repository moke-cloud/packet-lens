# PacketLens

見やすいPCAP解析GUI。Wiresharkの代わりに、トラブルシュート用途に特化したやさしいインターフェース。

> ⚠️ **Phase 1 (v0.1.x)**: 土台のみ。PCAP を開いてパケット数と解析時間が出るところまで。
> 宛先一覧 / タイムライン / 送受信量 / エラーサマリ / パケット詳細は順次実装中。

## 何を目指すか

「アプリの通信が止まってるかも」「この機器の PCAP を貰った、何が起きてる？」のときに、
**Wireshark のフィルタ式を書かなくても、どこに通信が出ていて何が落ちているかが一目で分かる**ことを狙うツールです。

予定している主要ビュー:

- **宛先一覧** — どのアプリ／IP に通信が出ているか。日本語ステータス付き（通信正常 / 再送あり / 接続失敗 / 片方向のみ）
- **接続状態タイムライン** — いつ通信が止まったか・再接続したかが横軸で見える
- **送受信量グラフ** — 帯域使用量の推移、無通信区間の自動マーク
- **エラー原因サマリ** — DNS 失敗 / TCP RST / 再送多発 / TLS handshake 失敗 などを自動検出
- **パケット詳細** — プロトコルツリー + ヘックス/ASCII + HTTP ボディ / TCP ストリーム再構築

## 前提

- Windows 10/11、または macOS
- [Wireshark](https://www.wireshark.org/) (tshark) がインストール済みであること
  - PacketLens は tshark を解析エンジンとして使います。同梱はしません

## 開発

```powershell
npm install
npm run dev
```

主要コマンド:

| コマンド | 用途 |
|---------|------|
| `npm run dev` | Electron + Vite HMR で開発実行 |
| `npm run build` | 本番ビルド |
| `npm run typecheck` | TypeScript 型チェック (main / renderer 双方) |
| `npm test` | Vitest |

## アーキテクチャ

- **Electron + TypeScript + React + Vite (electron-vite)**
- **解析エンジン**: tshark (Wireshark 同梱の CLI) を子プロセスで `-T ek` (ndjson) ストリーム出力させてパース
- **プロセス分離**: main で解析・集計、renderer は表示のみ（IPC 越し）
- **セキュリティ**: `contextIsolation: true` / `sandbox: true` / `nodeIntegration: false` / 厳格 CSP / `setWindowOpenHandler('deny')` / 外部 URL 起動は allowlist 経由

## ライセンス

MIT
