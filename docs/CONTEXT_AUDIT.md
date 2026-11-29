# Audit sistem konteks (2026-11-29)

## Alur data
`Store.list_messages` → `Runner::build_llm_messages` → `CompactionV2::compact_messages`
→ gate token/biaya → `Llm.chat_full/chat_stream_full(model, messages, tool_specs)`.

Prompt sistem dirakit dari tiga sumber: `agent.system_prompt` (operator), prompt
dasar core + addendum domain, dan — untuk engagement — `scope_reminder` di goal.
Goal lock (`v2:` + SHA-256 goal + scope kanonik) dibuat saat session prepare
tetapi tidak pernah dikirim ke model.

## Temuan utama

| # | Masalah | Dampak |
| --- | --- | --- |
| C1 | Scope diulang di tiga tempat (prompt operator, prompt core/domain, goal) | Wording beda; compaction bisa mengubah bentuknya di tengah run |
| C2 | Daftar tool di prompt dibuat sebelum `HandoffTool` dan role scoping | Model diberi tool yang sudah dihapus dan tidak diberi tool yang tersedia |
| C3 | "Use tools directly without asking for approval" kontradiksi dengan mode Ask | Instruksi tidakMode-aware |
| C4 | `tool_call_id` yang sama bisa menghasilkan 3 baris tool (deferred → real/cancelled → boot settlement) | Provider ketat bisa menolak; model melihat hasil kontradiktif |
| C5 | Compaction menyummarize system message ke-2 (truncation 400 chars) | "Never probe out-of-scope" dan role addendum bisa hilang |
| C6 | Baris assistant kosong / `"(no content)"` masuk ke konteks | Narasi kosong seperti yang dilihat operator |
| C7 | Error tool disimpan mentah (`ok=false error=…`) tanpa `tool_message_text`, `redact`, dan envelope | Kebocoran token/header/canary ke konteks |
| C8 | Teks scope dari brief dipromosikan ke system prompt tanpa redaction/escape | Injeksi prompt lewat dokumen eksternal |
| C9 | Estimator token gate (`len/4`, tool call = 1 token) beda dengan compaction | Context overflow bisa terjadi sebelum gate bicara |

## Perbaikan yang diterapkan
- `build_llm_messages` melewati baris dengan konten kosong agar tidak mengirim
  pesan assistant/tool kosong ke provider.
- Kalimat approval pada prompt dasar + prompt engagement dibuat bergantung mode
  (`full_auto` → langsung pakai tool; `ask` → tetap minta persetujuan).

## Rekomendasi tertunda (perlu keputusan operator)
- Satukan sumber prompt sistem, hasilkan daftar tool dari registry final.
- Satu baris final per `tool_call_id` (hapus placeholder saat resolusi).
- Funnel semua error tool lewat `tool_message_text` + `redact_canary_text`.
- Redact + escape semua teks turunan brief.
- Compaction: jangan menaruh teks user mentah di pesan system; sambungkan
  `should_compact` ke limit model nyata.
- Pitch gate ke `estimate_messages` dan hitung argumen tool call.

Catatan: audit ini read-only terhadap data; tidak ada riwayat sesi yang diubah.
