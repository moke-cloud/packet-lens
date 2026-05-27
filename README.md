# PacketLens

**見やすいPCAP解析GUI** — Wireshark の代わりに「障害切り分け」を最短ルートで終わらせるためのツール。

「アプリの通信が止まっているかも」「貰った pcap、何が起きてるか 30 秒で知りたい」のときに、フィルタ式を書かずに状況を把握できる Electron デスクトップアプリ。解析エンジンには Wireshark 付属の **tshark** を使う。

> v0.2.0 — 宛先一覧 / タイムライン / 送受信量 / パケット詳細 / エラーサマリ + フィルタ式コピー & 範囲抜き出し保存。

---

## 特徴

- **見るだけで分かる UI**: 宛先一覧テーブル / コネクションタイムライン / 送受信量グラフ / エラーサマリの 4 ビューを切り替えるだけ
- **エラー自動検出**: TCP RST / 再送ストーム / SYN にACKなし / TLS Alert / HTTP 4xx 5xx / DNS NXDOMAIN・SERVFAIL / ICMP unreachable
- **パケット詳細**: プロトコルツリー + Hex + ASCII 検索 / HTTP req-res ペア / Follow TCP Stream
- **絞り込み連動**: 接続クリック・IPクリック・時間範囲ドラッグが全ビューに反映
- **Wireshark へのエクスポート**: 現在の絞り込みを display filter としてコピー、選択範囲だけ `.pcapng` で書き出し
- **安全な設計**: 100万パケット級でも renderer に全行送らない（先頭 200,000 行で truncate）／contextIsolation + sandbox + 厳格 CSP

---

## 必要環境

- Node.js 20.12+（開発時のみ）
- **Wireshark がインストールされていること**（tshark を子プロセスとして使う）
  - macOS: `brew install --cask wireshark`
  - Windows: <https://www.wireshark.org/download.html>
  - Linux (Debian/Ubuntu): `sudo apt install wireshark-common`

PacketLens は tshark を同梱しない。標準パス → ユーザー指定パス → PATH の順で検索する。

---

## 開発

```bash
npm install
npm run dev        # electron-vite で開発起動
npm run typecheck  # 型チェック
npm run build      # main/preload/renderer のビルド出力 (out/)
```

### 配布バイナリの作成

```bash
npm run dist:win    # Windows NSIS installer (.exe)
npm run dist:mac    # macOS dmg
npm run dist:linux  # Linux AppImage
```

成果物は `dist/` に出力される。**コード署名はしていないので、Windows では SmartScreen 警告が、macOS では Gatekeeper の警告が出る**。社内配布や個人利用向け。

---

## 使い方

1. アプリを起動して `Ctrl/Cmd+O` で pcap / pcapng ファイルを開く
2. 「宛先一覧」で異常な接続（赤＝RST、黄＝再送、灰＝片方向）を眺める
3. 気になる接続をクリック → 全ビューが連動して絞り込まれる
4. 「タイムライン」「送受信量」で時間範囲をドラッグ → 障害発生時刻にズーム
5. 「パケット」タブで個別パケットを開く → ProtocolTree / Hex / HTTP / Follow Stream
6. 「エラー」タブで自動検出された異常一覧を確認
7. `Ctrl/Cmd+Shift+F` で現在の絞り込みを Wireshark display filter としてクリップボードへコピー
8. `Ctrl/Cmd+Shift+S` で絞り込み範囲だけ別の `.pcapng` に保存

---

## アーキテクチャ

```
src/
├── main/                  Electron main process (Node 環境、tshark 子プロセス管理)
│   ├── index.ts           BrowserWindow + セキュリティ硬化
│   ├── menu.ts            メニュー定義
│   ├── ipc.ts             IPC ハンドラ (Renderer ↔ Main)
│   ├── tshark/
│   │   ├── locate.ts      tshark バイナリの自動検出
│   │   ├── runner.ts      tshark を ndjson ストリーミング実行
│   │   ├── detail.ts      1パケット詳細 (verbose tree + hex)
│   │   └── stream.ts      Follow TCP Stream
│   └── pcap/
│       ├── aggregator.ts  5-tuple / Endpoints / Throughput / Errors の集計
│       ├── proto.ts       表示プロトコル名の決定
│       ├── info-line.ts   Wireshark Info 列の再現
│       ├── dns.ts         DNS Answer → IP/hostname マッピング
│       ├── ek-field.ts    tshark -T ek の version 差を吸収するアクセサ
│       └── save-filtered.ts  display filter で切り出して保存
├── preload.ts             contextBridge で safe API を露出
├── renderer/              React + Zustand UI (sandbox 内)
│   ├── App.tsx
│   ├── stores/pcap.ts     解析結果と絞り込み状態
│   ├── views/             5 つの主要ビュー
│   └── components/        TabBar / FilterBar / PacketList / DetailPanel ...
└── shared/                main ↔ renderer 共通型 + display filter ロジック
```

---

## セキュリティ設計

- **`contextIsolation: true` / `sandbox: true` / `nodeIntegration: false`** — renderer は Node API に触れない
- **厳格 CSP** — prod は `default-src 'self'` で外部リソース全拒否、dev のみ HMR 用に緩和
- **`setWindowOpenHandler('deny')` / `will-navigate` ガード** — renderer から新規ウィンドウや想定外 URL への遷移を不可
- **permission リクエスト一律拒否**
- **tshark パス検証**: basename allowlist (`tshark` / `tshark.exe`) + 長さチェック + `existsSync`
- **PATH poisoning 回避**: 標準パス → ユーザー指定 → PATH の順で検索
- **`shell.openExternal` は allowlist 経由のみ** (`https://www.wireshark.org/` のみ)
- **IPC 入力サニタイズ**: 文字種 / 長さ / 数値範囲 / 現在開いている pcap との一致を全て検証
- **display filter のサブセット文字種制限** で `tshark -Y` への注入を防止
- **prod では DevTools メニュー除外**、dev のみ自動 open
- **electron-fuses** で `RunAsNode` 無効・`NODE_OPTIONS` 注入無効・`--inspect` 無効・OS 鍵束で cookie 暗号化（`@electron/fuses` を `afterPack` で配布バイナリに直接適用）
- asar integrity 検証と `OnlyLoadAppFromAsar` は今回見送り（electron-builder 25 が asar integrity を埋めるタイミングと `flipFuses` の順序で互換性問題があり、有効化すると `ERR_FILE_NOT_FOUND` で起動できないため。実機確認済み）

---

## 既知の制限

- ライブキャプチャ非対応（Npcap 依存と権限問題を避けるため、`.pcap` / `.pcapng` 読み込み専用）
- パケット数 > 200,000 のときは表示が先頭 200,000 件に制限される（カウントは全件）
- HTTP/2 / QUIC のペイロード解析はバイナリのため基本情報のみ
- TCP stream の Follow は ASCII 表示のみ（バイナリ stream は ProtocolTree + Hex で見る）
- コード署名なし → Windows SmartScreen / macOS Gatekeeper 警告あり

---

## ライセンス

MIT — `LICENSE` を参照。

tshark は Wireshark Foundation 提供（GPL-2.0+）。PacketLens は tshark をバイナリとして子プロセス実行するのみで再配布しない。
