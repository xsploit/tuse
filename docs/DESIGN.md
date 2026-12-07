# Design, API contract, status

What the web UI looks like, the API it uses, and what is built.
The agent's name and avatar are the owner's choice; nothing here names a person.

## Front-end design (single file `agentd/web/index.html`, no external assets)

- Dark only. Background `#181819`; panels separated by 1px `#2c2c2e`; raised surfaces `#262628`/`#303032`; text `#fff`, secondary `#98989d`; user bubble `#0074e8`; agent bubble `#222224`; success `#3cb52e`; danger `#ff5a5f`; accent button `#0a84ff`. System UI font, 16px body, page titles 28px/600. Radii: bubbles 20px, cards 16px, pills 999px.
- **Left icon rail, 72px**: small agent avatar at top (not on Chat when the profile panel is open), then vertically centred icon buttons: Chat, Search, Feed, Ideas, Goals, Library; a short divider; pinned spaces (emoji icon); a "create a space" plus. At the bottom: Settings (two-line menu icon). Active item = round `#2e2e30` disc. Inline SVG outline icons, 1.75 stroke.
- **Chat**: message column; agent bubbles left, user bubbles right (blue), centred grey time separators; top floating pills "☰ Chats" (opens the side-chat drawer with search, "Start a side chat" empty state, New side chat) and a round phone button (Call). Bottom pill composer: "+" attach, "Message" placeholder, mic (dictation) which becomes a send arrow when there is text. Attachment chips above the input; paste and drag-drop. Quick replies = full-width dashed-border buttons inside the agent bubble; tapping sends that exact text. Reactions on agent messages. While working: one calm status line ("Opening a page…"), expandable for the steps; never raw events.
- **Approval card** inline in chat: what will happen in plain words, exact frozen payload (expandable, but always fully readable), reviewer note, Allow once / Allow for this task / Always allow (only those in `choices`) / Don't allow. **Secure entry card**: password input, save; value goes only to `secret.set`.
- **Right profile panel, 360px** (open by default ≥1100px, X closes, avatar reopens): big round avatar with pencil, name, green "Connected" (or red/grey), a 4-way segmented control: Activity (N scheduled tasks list; then tasks grouped Today / Yesterday / Earlier with title, outcome, time), Approvals (pending, then "Approvals history"), Identity (name + Edit, two gradient cards: red SOUL, blue MEMORY, each opening an editor), Screen (live agent screen + take over).
- **Feed**: "Feed" title, tune button (edit the brief, Generate now); posts with emoji icon, title, text, age, ⋯ (delete, why I created this), heart, Discuss (opens chat with the post quoted). **Ideas**: intro sentence, rows with icon, bold title, grey text, ⋯ dismiss; click = run it. **Goals**: green "Tracking" header, checkbox rows with title + grey status, one level of subgoals, ⋯ rename/delete/pause with confirm, Completed section. **Library**: switcher Spaces / Files / Skills, card grid with preview, icon, name, "Space · Nov 15", blue +.
- **Settings**: permissions (saved rules, removable), secrets (names only), background jobs (toggle, run now), connectors, models/status, audit log, OS events.
- 12-hour times. Phone width: rail becomes a bottom bar, the panel a full-screen sheet. Every control keyboard-reachable and labelled; visible focus; `prefers-reduced-motion`.

## API (all `POST /api/rpc` unless noted; existing methods in INTERFACES.md stay valid)

| Method | Params → result |
|---|---|
| `chat.list` | → `[{id,title,archived,created,updated}]`; `main` always exists and is first |
| `chat.create` `{title}` / `chat.update` `{id,title?,archived?}` / `chat.delete` `{id}` | `main` cannot be archived or deleted |
| `chat.messages` | `{chat,before?,limit?}` → newest-last `[{id,created,updated,source,prompt,status,result,reaction,attachments:[{id,name,mime,size}],options:[text]}]`; one row = one user turn plus its reply; `source` other than `human`/`cli`/`web` means the agent spoke first (hide `prompt`): `goal`, `trigger`, `hook`, `handoff` (a background agent's report), `mail` (inbox watch), `digest` (held messages, delivered together) |
| `chat.context` | `{task}` (brain: a running task) → `{recent, summary, earlier, window_start}`: what one turn sees of its chat, never anything from before the last `memory.reset`. `recent` = the newest turns word for word, ending with the turn itself (at most 40, within 40,000 characters, never fewer than 6). A turn holding no private data sees a private turn's reply as a placeholder naming its id; `chat.turn {task,id}` returns that turn and makes the reading task private (the brain's `recall_turn`). `earlier` = how many older turns are not shown; `summary` = running notes of that older part, kept in table `chat_notes`. Once 6 older turns are not covered, the broker rewrites the notes in the background (researcher model, at most 30,000 characters of input, 10 minutes' wait after a failure) from the human's own words and the replies of turns that held no private data, fenced as data, each line attributed. `memory.reset` deletes the notes. The brain cannot call `chat.messages`. |
| `task.submit` | adds `chat` (default `main`) and `attachments:[fileId]` |
| `task.react` | `{id,reaction}` (`""` clears) |
| `search` | `{query}` → `{messages:[{id,chat_id,created,prompt,result}],items:[item],memory:[{key,value}]}` |
| `item.list` `{kind,limit?}` | kinds `feed`,`idea`,`space`,`skill`,`journal`,`file`,`secret_request` → `[{id,created,updated,kind,title,body,data,status}]` (`data` is an object; for `space` and `skill`, `body` is omitted). Also `text_draft`, `person`, `day`, `briefing`: see INTERFACES.md |
| `item.get` `{id}` / `item.set` `{id,title?,body?,status?,data?}` / `item.delete` `{id}` / `item.add` `{kind,title,body,data?}` | statuses: feed `new\|liked`, idea `new\|done\|dismissed`, space `active\|pinned`, skill `draft\|enabled\|disabled` (agent-written skills start as `draft`; only a human can enable), secret_request `new\|done\|dismissed` |
| `item.data` fields | feed `{icon,why,url}`, idea `{icon,prompt}`, space `{icon}`, skill `{description,learned}`, file `{mime,size}`, secret_request `{name,reason,tools,hosts}` |
| `file.put` `{name,mime,data(base64)}` / `file.get` `{id}` → `{name,mime,data}` | max 16 MB; delete with `item.delete` |
| `profile.get` / `profile.set` | `{name,avatar,soul,feed_brief}`; `avatar` is a small `data:image/...` URL or an emoji |
| `job.list` / `job.set` `{id,enabled}` / `job.run` `{id}` | `[{id,title,schedule,enabled,last_run,last_status,summary}]` |
| `approval.history` `{limit}` | decided approvals, newest first |
| `secret.set` `{name,value,tools,hosts,request?}` / `secret.delete` `{name}` | humans only; `secrets.catalog` lists names. Values are never returned |
| `connector.list` / `connector.set` `{id,method,permission}` | `[{id,title,help,secret,hosts,connected,methods:[{name,params,writes,permission}]}]`; permission `allow\|ask\|deny`. Connect = `secret.set {name:secret, value, tools:["connector"], hosts}`; disconnect = `secret.delete` |
| `goal.add` adds `parent` | `goal.update` `{id,text}`, `goal.delete` `{id}` (also its subgoals). Rows gain `parent`, `note` |
| `GET /screen/vnc.html#...` | live screen, see `updateScreen` in the current UI |

New SSE events: `prefs` `{}`, `chats` `{}`, `item` `{id,kind}`, `profile` `{}`, `job` `{id}`, and `task_event` kind `options` `{choices:[text]}`.

Spaces are agent-written HTML. Show them ONLY in `<iframe sandbox="allow-scripts" srcdoc=...>`, never with `allow-same-origin`. Everything else from the API is untrusted text: `textContent`, or the existing safe markdown renderer.

## Status (2026-12-02)

| Feature | State |
|---|---|
| Continuous main chat, side chats, search, reactions, quick replies, attachments | built; unit/e2e/UI tests on mocks; not yet driven by a real model |
| Approval cards and history, secure entry cards | built, tested |
| Feed, Ideas, Goals with subgoals, Library (spaces, files, skills), profile panel, SOUL/MEMORY | built, UI tested on mock data |
| Memory upkeep, ideas, dreaming, skill review, feed writer, heartbeat | built; output validation tested; never run against a real model |
| Live agent screen | works in the VM through the web UI; takeover not tested |
| Call / dictation | live calls through Fish Audio (Drama 3 or Live 3, `voice.rs`), tested with a real call from a recorded voice, including handing work to the agent; not tested with a real microphone or on a phone. Without a Fish key: browser speech APIs. Browsers require HTTPS or localhost. Second engine: Codex live voice (`codex_voice.rs`, experimental), proven against real Codex 0.172.0 on a PC with the same settings, not yet signed in on a Pi |
| Connectors | framework + Slack, GitHub, Notion, Todoist; request building tested, no real account connected |
| Gmail and Outlook | built: sign-in with the human's own app registration, or app-password IMAP/SMTP (Gmail, iCloud); tests use fake servers, no real account connected |
| Remote MCP services with click-to-sign-in | built: discovery, self-registration, PKCE, refresh, pinned tools; tested against a fake service, no real service connected |
| Texting | built as draft cards the human sends from their phone; no reading of texts, no sending by the agent |
| Messenger and other sites without an API | missing; browser only |
| Model providers: Vercel, Anthropic, OpenAI, Meta, ChatGPT plan, local, own endpoints; per-role choice | built; ChatGPT sign-in follows OpenAI's open-source flow but was never run against a real account |
| Coding engines: Claude Agent SDK, Codex SDK, Muse Code SDK | built (engine.mjs + keyless relay); Claude and Codex SDKs ran against a fake model; Muse never run |
| Agent's own mailbox | missing: needs a mail domain/provider |
| External side chats (agent talks to other people) with discretion rules | missing |
| Wallet / checkout, one-time login codes, login agent | missing; payments stay blocked |
| Inbox watch | built: cheap polling, one read-only turn with only the mail tool, back-off; unit/e2e tested, no real mailbox or model |
| Quiet hours and daily message limit, held messages delivered together | built, unit/e2e tested; no settings screen yet |
| Calendar (Google, Microsoft) | built on the Gmail and Outlook sign-ins, no invitations; tested against a fake service, no real account. Older sign-ins must reconnect |
| People pages, dated daily logs, goal briefings | built; output validation tested, never run against a real model; no screens yet. Group pages missing |
| Documents, PDFs, decks, spreadsheets | built: `document` tool (docx, pdf, pptx, xlsx) into the library; generator tested, not yet used by a real model |
| Generated avatar | emoji or image only |
| Background sub-agents with a handoff turn | built (broker and brain; unit and e2e tests on a fake model, never run against a real model); marked in the Activity panel |
| Pre-approval of one exact later action | built, unit/e2e tested |
| Deferred tool loading | missing |
| Chrome extension / phone app | missing (web UI works at phone width) |
