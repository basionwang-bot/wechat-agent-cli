---
name: wx-content-reader
description: Read one user-selected WeChat public-account link or downloaded document attachment on macOS, with explicit network and AI-context consent.
---

# wx-content-reader — 读取群内文章与附件

Use this skill when a user wants Codex to summarize, answer questions about, or extract key points from a **specific** public-account article link or one document attachment in their local WeChat data. It complements `wx-cli`: `wx-cli` locates local message metadata; this skill reads only the item the user selects.

## Scope and local-data boundary

- This is macOS-only and requires that the user is authorized to access the WeChat account and conversation. Follow the first-use and key-extraction safeguards in `$wx-cli` when those are needed.
- First identify the exact conversation, time range, message, or `server_id` the user named. Query the smallest useful scope: use `contacts --search`, `sessions --limit 10`, or `query <talker> --limit 10` only to resolve an explicitly named target. Do not silently read an entire conversation.
- When the user has selected a message, retrieve just that message with:

  ```bash
  wx-cli query "<talker>" --around-server-id <server_id> --context 0 --limit 1 --format json
  ```

- Do not use `--all`, `--show-hidden`, bulk `export`, `watch`, or a server bound to `0.0.0.0`. Do not send WeChat messages, alter WeChat data, or put message data, database files, keys, decrypted caches, or attachments in the repository, logs, or an external service.

If the user has not chosen one link or one attachment, show only the minimal candidate metadata required to choose, then ask them to identify it by title and `server_id`.

## Public-account links

For a selected link message, obtain its Link fields (`title`, `des`, and `url`) from the one-message JSON result. Present the title, summary, and original URL before accessing the page.

Immediately before opening the URL, ask for a separate, explicit confirmation in plain language. State both facts: opening it makes a network request, and the article body will enter the AI service context the user is using for analysis. For example:

> 我已定位到《<标题>》：<原始 URL>。读取正文会访问该网站，且正文会进入您正在使用的 AI 服务上下文以便总结。是否同意我现在读取该链接？

Only open the original URL after the user agrees. Do not use alternate mirrors, login workarounds, payment bypasses, cached copies, or browser automation to evade access controls. If the page requires login/payment, is deleted, or cannot be read, report that honestly. After a successful read, give the requested summary or analysis and retain the original URL in the response.

## Attachments

Process exactly one user-selected file message at a time. Before reading its contents, say that the file contents will enter the AI service context used for analysis and obtain confirmation.

After consent, locate the selected attachment without copying or exporting it:

```bash
wx-cli attachment "<talker>" --server-id <server_id>
```

This command requires both the resolved talker and exact `server_id`; it returns JSON metadata and an absolute local path only when WeChat has already downloaded the selected file. It does not scan a chat, guess by a repeated filename, or create an exported copy. If it reports that the attachment is not downloaded locally, ask the user to download that file in WeChat first and retry.

Pass the returned local path to the appropriate local Codex document capability:

- PDF: read and summarize the PDF locally.
- DOCX: use local document reading.
- XLSX: use local spreadsheet reading.
- PPTX: use local presentation reading.
- TXT and other plain text: read only the selected file.

Do not upload the file yourself or persist a copy in the repository. Keep any answer limited to the user’s requested summary, Q&A, or key-point extraction.

## Response checklist

For an article, include its title and original URL. For an attachment, identify the selected filename and message `server_id` without echoing unnecessary path details. State access failures plainly. Never claim to have read content that was unavailable or not authorized.
