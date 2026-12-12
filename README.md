> **已合并（2026-12-12）**：本仓库与另外两个 PDF 组件仓库合并为 [quirewise-pdf-sdk](https://github.com/Quirewise/quirewise-pdf-sdk)。本仓库的代码位于新仓库的 `view/` 子目录，完整历史已导入。本仓库已归档，只读。

# quirewise-pdf-view

应用层 PDF 句柄层（M0 骨架）。它不做渲染，只把 **quirewise-pdf** 的解析结果变成
一个可持有、可解锁、可查询的稳定句柄：

- `QwPdfViewDoc`：打开（内存/文件）、关闭、错误契约；
- `QwPdfViewPageInfo`：MediaBox / CropBox / Rotate / UserUnit，旋转后的
  width/height（点）；
- 加密三态：`UNLOCKED` / `LOCKED` / `WRONG_PASSWORD`，`qw_pdf_view_unlock()`
  在不销毁句柄的前提下重新打开；
- 所有可失败入口返回 `QwStatus`，错误经 `QwError` 暴露；二进制数据只走
  指针 + 长度。

## 依赖方向

```
quirewise-types ← quirewise-core ← quirewise-pdf ← quirewise-pdf-view
```

`quirewise-pdf` 的解析器契约以 `quirewise/pdf/internal/pdf_internal.h` 安装；
该头文件是内部 ABI，不承诺稳定，随解析器一起演进。

## 构建

```cmake
add_subdirectory(quirewise-pdf-view)
target_link_libraries(app PRIVATE Quirewise::PdfView)
```

或安装后用 `find_package(QuirewisePdfView CONFIG REQUIRED)`。

## 状态

M0 骨架：句柄、page_info、加密三态、错误与预算字段。显示列表、blob/字体描述、
outline/link、字符 quad/line_id 在后续里程碑加入。

## 线程与预算契约（R8 / R9）

- 打开后的解析结果不可变；**句柄本身非线程安全**，推荐“每线程一个句柄”；
- 快照（QwPdfViewPageText/PageImages/PageFonts）由调用方拥有，创建后
  可跨线程只读，释放时把占用归还给句柄预算；
- QwLimits 在打开时固定：max_bytes 限制输入字节数，max_memory 限制
  句柄上未归还的快照总字节数，超限返回 QW_STATUS_ERR_RESOURCE_LIMIT。
