# PacketLens

**見やすいPCAP解析Webアプリ** — Wireshark の代わりに「障害切り分け」を最短ルートで終わらせるためのツール。

「アプリの通信が止まっているかも」「貰った pcap、何が起きてるか 30 秒で知りたい」のときに、フィルタ式を書かずに状況を把握できる **ブラウザ完結型** ツール。解析エンジンは社内サーバー上の **tshark**（Wireshark 付属）を使う。

> v0.3.0 — Electron デスクトップアプリから **クライアント/サーバー型 Web アプリ** へ全面移行。
> クライアントに exe もインストールも不要。ブラウザと URL だけで使える。

---

## なぜ Web アプリなのか

社内環境では未署名 exe が SmartScreen / AppLocker 等でブロックされることがある。PacketLens は配布物を **exe にしない**:

- **クライアント**: ブラウザだけ。インストール不要・実行ブロックの対象外。
- **サーバー**: 社内サーバーに常駐する Node.js サービスが tshark を呼ぶ。
- **解析エンジンは tshark のまま** → 詳細ツリー・再送判定・Follow Stream など機能は無妥協。

```
ブラウザ (React SPA)  ──HTTP/SSE──▶  Node.js (Fastify)  ──spawn──▶  tshark
   pcap をアップロード        進捗/結果をストリーム          解析（社内サーバー上）
```

---

## 特徴

- **見るだけで分かる UI**: 宛先一覧 / コネクションタイムライン / 送受信量グラフ / エラーサマリ / パケット の 5 ビュー
- **エラー自動検出**: TCP RST / 再送ストーム / SYN にACKなし / TLS Alert / HTTP 4xx 5xx / DNS NXDOMAIN・SERVFAIL / ICMP unreachable
- **パケット詳細**: プロトコルツリー + Hex + ASCII / HTTP req-res ペア / Follow TCP Stream（すべて tshark 品質）
- **絞り込み連動**: 接続クリック・IPクリック・時間範囲ドラッグが全ビューに反映
- **Wireshark へのエクスポート**: 現在の絞り込みを display filter としてコピー、選択範囲だけ `.pcapng` でダウンロード
- **ドラッグ&ドロップ / Ctrl+O** で pcap を開く。アップロード進捗・解析進捗をリアルタイム表示
- **多人数耐性**: セッション隔離・tshark 同時実行のキューと上限・TTL での一時ファイル自動削除

---

## 必要環境

### サーバー（社内サーバー 1 台）
- **Node.js 20 LTS 以上**
- **Wireshark / tshark がインストールされていること**（解析エンジン）
  - 推奨: tshark 4.4 系 / 4.6 系の最新。古い版は pcap 解析の脆弱性に注意
  - Windows: <https://www.wireshark.org/download.html>
  - Linux (Debian/Ubuntu): `sudo apt install tshark`

### クライアント
- モダンブラウザ（Edge / Chrome / Firefox）。インストール不要。

---

## 開発

```bash
npm install
npm run dev        # client(vite:5173) と server(tsx:8080) を同時起動。/api は 8080 にプロキシ
npm run typecheck  # 型チェック（client + server）
npm test           # ユニットテスト（vitest）
```

開発時は <http://localhost:5173> を開く。

---

## ビルドと配備

```bash
npm run build      # client -> dist/client、server -> dist/server/index.js
npm start          # node dist/server/index.js（API + 静的フロントを同一オリジンで配信）
```

社内サーバーでの配備手順:

1. リポジトリを配置し `npm ci` → `npm run build`
2. ビルド後に本番依存のみへ: `npm prune --omit=dev`（実行時に必要なのは fastify 系 3 パッケージのみ。react 等はビルド専用で devDependencies）
3. 環境変数を設定して `npm start`
   - 設定はプロセス/サービスの環境変数で渡す（サーバーは `.env` を自動読み込みしない）。`.env.example` は項目の一覧リファレンス。
   - Windows サービス化: [NSSM](https://nssm.cc/) 等で `node dist/server/index.js` を常駐（環境変数は `AppEnvironmentExtra` 等で設定）
   - Linux: systemd ユニットで常駐（`Environment=` で設定）。Node 20 LTS 以上が必要（`engines` で明示）
4. リバースプロキシ（nginx / IIS ARR）配下に置く場合は **SSE のバッファリングを無効化**すること
   - nginx: `proxy_buffering off;`（本アプリは `X-Accel-Buffering: no` も送出）

### 設定（環境変数）

`.env.example` を参照。主なもの:

| 変数 | デフォルト | 説明 |
|------|-----------|------|
| `PACKETLENS_PORT` | 8080 | リッスンポート |
| `PACKETLENS_TSHARK_PATH` | (自動検出) | tshark 絶対パス。**UI からは変更不可**（RCE 防止） |
| `PACKETLENS_MAX_UPLOAD_MB` | 1024 | アップロード上限 |
| `PACKETLENS_MAX_CONCURRENT` | CPU-1 | tshark 同時実行上限 |
| `PACKETLENS_SESSION_TTL_MIN` | 30 | アイドルセッション保持分数 |
| `PACKETLENS_DATA_DIR` | OS temp/packet-lens | 一時ファイル置き場 |

---

## 使い方

1. ブラウザで PacketLens の URL を開く
2. `Ctrl+O` または画面にドラッグ&ドロップで pcap / pcapng をアップロード
3. 「宛先一覧」で異常な接続（赤＝RST、黄＝再送、灰＝片方向）を眺める
4. 気になる接続をクリック → 全ビューが連動して絞り込まれる
5. 「タイムライン」「送受信量」で時間範囲をドラッグ → 障害発生時刻にズーム
6. 「パケット」タブで個別パケットを開く → ProtocolTree / Hex / HTTP / Follow Stream
7. 「エラー」タブで自動検出された異常一覧を確認
8. `Ctrl+Shift+F` で現在の絞り込みを Wireshark display filter としてコピー
9. `Ctrl+Shift+S` で絞り込み範囲だけ `.pcapng` でダウンロード

---

## アーキテクチャ

```
src/
├── server/                Node.js バックエンド（tshark を子プロセス実行）
│   ├── index.ts           Fastify 起動 + 静的配信 + グレースフルシャットダウン
│   ├── routes.ts          API ルート (/api/*) + SSE
│   ├── context.ts         共有状態（設定・セッション・セマフォ・tshark 検出）
│   ├── service.ts         解析ジョブのライフサイクル（セマフォ + 進捗配信）
│   ├── analyze.ts         tshark -T ek → Aggregator のオーケストレーション
│   ├── core/
│   │   ├── config.ts      環境変数ベースの設定
│   │   ├── session.ts     セッション隔離・一時ファイル・TTL スイープ
│   │   ├── concurrency.ts tshark 同時実行セマフォ
│   │   └── validate.ts    マジックナンバー判定 / 入力サニタイズ
│   ├── tshark/
│   │   ├── locate.ts      tshark 検出（env→標準パス→PATH）
│   │   ├── runner.ts      -T ek ストリーミング（タイムアウト・上限・abort）
│   │   ├── kill.ts        子プロセスツリーの確実な停止
│   │   ├── detail.ts      1パケット詳細（verbose tree + hex）
│   │   └── stream.ts      Follow TCP Stream
│   └── pcap/
│       ├── aggregator.ts  Endpoints / Throughput / Errors の集計
│       ├── ek-field.ts    tshark ek の版差吸収（ネスト flatten / 型 / ISO時刻）
│       ├── proto.ts       表示プロトコル名の決定
│       ├── info-line.ts   Wireshark Info 列の再現
│       ├── dns.ts         DNS Answer → IP/hostname マッピング
│       └── save-filtered.ts  display filter で切り出して保存
├── client/                React + Zustand SPA（ブラウザ）
│   ├── App.tsx            アップロード / SSE / ショートカット / D&D
│   ├── api.ts             サーバー API クライアント（fetch / XHR / EventSource）
│   ├── stores/pcap.ts     解析結果と絞り込み状態
│   ├── views/             5 つの主要ビュー
│   └── components/        TabBar / FilterBar / PacketList / DetailPanel ...
└── shared/                client ↔ server 共通型 + display filter ロジック
```

---

## セキュリティ設計

- **tshark パスは UI から設定不可**（管理者の環境変数のみ）→ 任意実行ファイル指定による RCE を排除
- **セッション隔離**: 推測不能な UUID v4 ごとに一時ディレクトリ。クライアントからファイルパスを受け取らない（パストラバーサル不可）
- **アップロード検証**: マジックナンバーで pcap/pcapng を判定（拡張子・MIME を信用しない）、サイズ上限超過は 413
- **display filter の文字種 allowlist** + **先頭ハイフン拒否**で `tshark -Y` への注入を防止（spawn の args 配列でシェル注入も不可）
- **`WIRESHARK_DISABLE_LUA=1`** で Lua dissector を無効化、`-n` で名前解決無効
- **暴走 pcap 対策**: 解析にタイムアウト + 最大パケット数、SSE 切断で子プロセスを kill
- **同時実行セマフォ**で tshark プロセスの枯渇を防止（多人数耐性）
- **一時ファイルの確実な削除**: セッション TTL スイープ + 起動時の残骸掃除 + シャットダウン時の全削除
- 同一オリジン配信（CORS 不要）

### 配備時の追加ハードニング推奨
- tshark を **非 root / 最小権限**で実行（Linux: systemd の `User=`、`ProtectSystem` 等）
- 可能なら tshark を **サンドボックス**（Linux bubblewrap/landlock、Windows AppContainer）
- 信頼できない pcap を扱う場合は tshark を最新へ（dissector の脆弱性対策）
- 不特定多数に公開する場合は **アップロードのレート制限**（リバースプロキシ or `@fastify/rate-limit`）を併用。アプリ側は `PACKETLENS_MAX_SESSIONS` / `PACKETLENS_MAX_UPLOAD_MB` / TTL で総量を制限済みだが、per-IP 制限はプロキシ層が確実
- アクセス制御（社内 SSO / プロキシ認証）配下での運用を推奨

---

## 既知の制限

- ライブキャプチャ非対応（`.pcap` / `.pcapng` 読み込み専用）
- パケット数 > 200,000 のときは表示が先頭 200,000 件に制限される（カウントは全件、エンジン上限は 500 万）
- HTTP/2 / QUIC のペイロード解析はバイナリのため基本情報のみ
- TCP stream の Follow は ASCII 表示のみ（バイナリ stream は ProtocolTree + Hex で見る）
- 巨大ファイルはアップロード時間 + サーバー解析時間がかかる（タイムアウトはサイズに応じて自動調整）

---

## ライセンス

MIT — `LICENSE` を参照。

tshark は Wireshark Foundation 提供（GPL-2.0+）。PacketLens は tshark をバイナリとして子プロセス実行するのみで再配布しない。
