# PacketLens Phase 2–6 実装計画（作業メモ）

最終更新: 2026-05-27 / 担当: zerozero

> 「作りかけはNG」が最重要制約。各 Phase を完成させてからコミットする。
> Phase 1 (v0.1.0) は完了済み (https://github.com/moke-cloud/packet-lens)。

---

## 全体方針

- 解析は main プロセス完結。renderer には集計済みサマリと「クリックされたパケットの詳細」だけ IPC で渡す
- パケット行を renderer に全部送らない（100万パケットで詰む）
- tshark を 3 用途で使う:
  1. **集計用**: `tshark -r FILE -T ek -n` (ndjson ストリーム) → main で集計
  2. **詳細用**: `tshark -r FILE -Y "frame.number==N" -V -x` (1パケットだけ verbose+hex)
  3. **ストリーム用**: `tshark -r FILE -q -z "follow,tcp,ascii,N"`

---

## Phase 2: 宛先一覧 (Endpoints)

### Main 側

- [ ] `src/main/pcap/types.ts` — 解析結果の共通型
- [ ] `src/main/pcap/dns.ts` — DNS Q/A から IP → ホスト名テーブル
- [ ] `src/main/pcap/aggregator.ts` — 5-tuple ごとに集計
  - 集計キー: `srcIP:srcPort → dstIP:dstPort/protocol`
  - 値: パケット数、送信バイト、受信バイト、最終時刻、TCP状態フラグの累積
  - ステータス判定:
    - 緑: 双方向データあり・エラーなし
    - 黄: TCP retransmission 検出
    - 赤: SYN のみ / RST 受信 / TLS Alert
    - 灰: 片方向のみ

### Renderer 側

- [ ] `src/renderer/stores/pcap.ts` — Zustand: analysis result + filter state
- [ ] `src/renderer/views/EndpointsView.tsx` — テーブル表示
- [ ] `src/renderer/components/StatusBadge.tsx` — 日本語ラベル
- [ ] 行クリック → 詳細パネルに 5-tuple フィルタ
- [ ] IP/ホスト名クリック → 全ビュー絞り込み

---

## Phase 3: タイムライン + 送受信量

### Main 側

- [ ] `src/main/pcap/timeline.ts` — TCP コネクションごとのイベント抽出
  - SYN / SYN-ACK / FIN / RST / data / retransmit を時系列で
- [ ] `src/main/pcap/throughput.ts` — 1秒粒度ビニング
  - 全体・宛先別・プロトコル別の bps/pps
  - 無通信区間検出（連続 N 秒 0 パケット）

### Renderer 側

- [ ] `src/renderer/views/TimelineView.tsx` — 各コネクションを横バーで描画
  - SVG 直書き（コネクション数 < 数百のうちはこれで足りる）
  - SYN 青三角・FIN 黒三角・RST 赤マーカー・再送 黄マーカー
- [ ] `src/renderer/views/ThroughputView.tsx` — Recharts で折れ線
  - 送信(上向き) / 受信(下向き)
  - 凡例で 宛先別 / プロトコル別 / 全体 切替
- [ ] 時間範囲ドラッグ選択 → store の filter.timeRange を更新、他ビュー連動

---

## Phase 4: パケット詳細パネル（中身まで見る）

### Main 側

- [ ] `src/main/tshark/detail.ts` — 1パケット詳細取得
  - `tshark -r FILE -Y "frame.number==N" -V` → 階層化テキストを木構造にパース
  - `tshark -r FILE -Y "frame.number==N" -x` → 16進ダンプを `{offset, hexBytes[16], asciiBytes[16]}[]` にパース
  - キャッシュ: LRU で 50 パケット程度
- [ ] `src/main/tshark/stream.ts` — `tshark -z follow,tcp,ascii,N` をパースして方向別チャンクへ
- [ ] HTTP リクエスト/レスポンス抽出: ek 出力で `http.*` フィールドを拾い、メソッド・URI・ヘッダ・ボディをペアにする
  - ボディの Content-Type で表示分岐 (JSON/HTML/プレーン)

### Renderer 側

- [ ] `src/renderer/components/DetailPanel.tsx` — 3ペイン: PacketList / ProtocolTree / HexView
- [ ] `src/renderer/components/PacketList.tsx` — react-window で仮想スクロール
  - 列: # / 時刻 / src→dst / proto / len / Info(HTTPメソッド・DNSクエリ等)
  - 再送・RST 行は背景色で警告
- [ ] `src/renderer/components/ProtocolTree.tsx` — 折りたたみツリー
  - フィールドクリック → HexView の対応バイトをハイライト
- [ ] `src/renderer/components/HexView.tsx` — オフセット / 16進 16バイト/行 / ASCII
  - ProtocolTree で選んだフィールド範囲を反転表示
  - 検索（ASCII / hex pattern）
- [ ] `src/renderer/components/HttpRequestCard.tsx` — HTTP req/res 整形ビュー
  - JSON はインデント、HTML はソース表示、画像はサイズだけ
- [ ] `src/renderer/components/TcpStreamView.tsx` — Follow TCP Stream
  - クライアント→サーバー赤・サーバー→クライアント青で時系列にチャンク連結

---

## Phase 5: エラーサマリ + 仕上げ

### Main 側

- [ ] `src/main/pcap/errors.ts` — 異常検出
  - DNS rcode != 0 (NXDOMAIN=3, SERVFAIL=2)
  - TCP retransmission（同一stream 5回以上）
  - TCP RST 受信
  - TCP SYN → ACK なし（接続失敗）
  - TLS Alert（record_type=21）
  - HTTP status >= 400
  - ICMP type 3 (destination unreachable)
- [ ] `src/main/pcap/filter-export.ts` — 現在の click filter を Wireshark display filter 文字列に変換
  - 例: `ip.addr == 10.0.0.1 && tcp.port == 443 && frame.time >= "..."`
- [ ] `src/main/pcap/save-filtered.ts` — `tshark -r INPUT -Y "FILTER" -w OUTPUT` で抜き出し保存

### Renderer 側

- [ ] `src/renderer/views/ErrorsView.tsx` — カード形式、重大度順
  - カードクリック → 該当パケットを詳細パネルにフォーカス
- [ ] `src/renderer/components/TabBar.tsx` — 4 ビュー切替
- [ ] App.tsx 全面書き換え: 上タブ + 下詳細パネル
- [ ] メニュー追加: 「ファイル > フィルタ式をコピー」「ファイル > 選択範囲を pcap で保存」

---

## Phase 6: 配布

- [ ] `electron-builder.yml` — Win NSIS / Mac dmg
  - asar 有効
  - electron fuses 設定（RunAsNode 無効、CookieEncryption 有効、EmbeddedAsarIntegrityValidation 有効）
  - app icon (assets/icon.ico, icon.png) — プレースホルダで OK
- [ ] `package.json` に `"build"` セクションと `"dist"` スクリプト追加
- [ ] README 更新: 使い方・スクショ・既知問題（コードサイニング無し→SmartScreen警告の説明）

---

## やらないこと（明示）

- ライブキャプチャ（Npcap依存・権限問題回避のため将来）
- 全プロトコル網羅（Wiresharkの真似はしない、HTTP/TLS/DNS/TCP/UDP/ICMPに集中）
- ライト/ダークテーマ切替（ダークのみ）
- 自動アップデート（手動 GitHub Release）
- コード署名（Phase 6 完了後に別途検討）

---

## 依存追加が必要

- `recharts` — 送受信量グラフ
- `react-window` + `@types/react-window` — パケット一覧の仮想スクロール
- `electron-builder` (devDep) — Phase 6 配布

---

## 完了 / コミットの単位

各 Phase の機能が **エンドツーエンドで動く** 状態でひとコミット。
- Phase 2 完了 → commit `feat(phase-2): Endpoints view`
- Phase 3 完了 → commit `feat(phase-3): timeline + throughput`
- Phase 4 完了 → commit `feat(phase-4): packet detail panel`
- Phase 5 完了 → commit `feat(phase-5): error summary + filter export`
- Phase 6 完了 → commit `chore(phase-6): electron-builder distribution`

最後に `v0.2.0` タグを切って GitHub Release で `.exe` を配布。

---

## 既知の不確定要素 / 後で確認

- tshark `-T ek` 出力のフィールド命名（`ip_ip_src` vs `ip_src`）はバージョン依存の可能性。実 PCAP で確認しながら defensive アクセスを徹底
- 100MB / 100万パケット級の解析時間目標 30 秒の達成可否は実測してから判定
- Node 22 へ上げて Electron 42 に行くタイミング（今は Electron 41 で固定）
