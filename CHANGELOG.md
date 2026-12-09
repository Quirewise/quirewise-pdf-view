# Changelog

## 0.1.0 - 2026-12-09

- New package: application-facing PDF handle layer over `quirewise-pdf`.
- `qw_pdf_view_open_memory/open_file/close`, `qw_pdf_view_page_count`,
  `qw_pdf_view_page_info` (MediaBox/CropBox/Rotate/UserUnit).
- Three-state encryption contract (`UNLOCKED`/`LOCKED`/`WRONG_PASSWORD`) with
  in-place `qw_pdf_view_unlock`.
- `quirewise-pdf` now installs `quirewise/pdf/internal/pdf_internal.h`.
