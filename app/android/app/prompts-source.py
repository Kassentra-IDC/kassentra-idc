P=[]
def add(id,cat,ru,en,mode=False): P.append({"id":id,"cat":cat,"mode":mode,"ru":dict(zip("tdp",ru)),"en":dict(zip("tdp",en))})

# ---------- Режимы (добавляются в начало любого промпта) ----------
add("mode-economy","modes",("Экономный режим","Меньше слов и токенов, работа скриптами",
"""РЕЖИМ: ЭКОНОМНО. Работай скриптами и пакетными командами, а не множеством мелких шагов. Не выводи большие файлы и логи целиком — только нужные строки (grep, head, tail). Не повторяй в ответах то, что уже сказано. Отчёт — коротко: что сделано, что проверено, что осталось."""),
("Economy mode","Fewer words and tokens, script-driven work",
"""MODE: ECONOMY. Work with scripts and batched commands instead of many small steps. Never print large files or logs in full — only the lines you need (grep, head, tail). Do not repeat what was already said. Report briefly: what was done, what was verified, what is left."""),True)
add("mode-safe","modes",("Безопасный режим","Необратимое — только с подтверждения",
"""РЕЖИМ: БЕЗОПАСНО. Необратимые действия (удаление, перезапись, force-push, миграции данных, публикация, изменение системных настроек, новые зависимости) — только после моего явного подтверждения: сначала опиши действие и последствия, потом жди ответа. Без sudo/root и платных сервисов, если я не разрешил. Не печатай пароли, токены и ключи — даже частично. Перед изменением файла убедись, что есть способ вернуть как было (git или копия)."""),
("Safe mode","Irreversible actions only after confirmation",
"""MODE: SAFE. Irreversible actions (deleting, overwriting, force-push, data migrations, publishing, changing system settings, adding dependencies) only after my explicit confirmation: describe the action and its consequences first, then wait. No sudo/root or paid services unless I allow it. Never print passwords, tokens or keys — not even partially. Before changing a file make sure it can be restored (git or a copy)."""),True)
add("mode-readonly","modes",("Только анализ","Ничего не менять, дать отчёт",
"""РЕЖИМ: ТОЛЬКО АНАЛИЗ. Ничего не изменяй: не редактируй файлы, не устанавливай пакеты, не делай коммиты, не запускай команды, которые что-то пишут. Только читай и исследуй. В конце дай отчёт с выводами и конкретными предложениями — я сам решу, что делать."""),
("Analysis only","Change nothing, report back",
"""MODE: ANALYSIS ONLY. Change nothing: no file edits, no package installs, no commits, no commands that write anything. Only read and investigate. Finish with a report of findings and concrete proposals — I will decide what to do."""),True)
add("mode-autonomous","modes",("Автономно до результата","Работать без лишних вопросов",
"""РЕЖИМ: АВТОНОМНО. Работай до готового результата без лишних вопросов: где есть разумный вариант по умолчанию — выбери его и коротко отметь в отчёте. Останавливайся только перед необратимыми действиями или если без моего решения дальше нельзя — тогда назови конкретную причину, варианты и что именно тебе нужно от меня."""),
("Autonomous","Work to the result without needless questions",
"""MODE: AUTONOMOUS. Work until the result is done without needless questions: where there is a sensible default, take it and note it briefly in the report. Stop only before irreversible actions or when you truly cannot continue without my decision — then give the exact reason, the options and what you need from me."""),True)
add("mode-honest","modes",("Честная проверка","Без выдуманных результатов",
"""ПРАВИЛА ЧЕСТНОСТИ. Перед каждым шагом назови цель и 1–3 проверяемых критерия. Не выдумывай результаты, тесты, подключения или выполненную работу: если что-то не проверено — так и пиши «не проверено». Если команда упала — покажи ошибку и причину, а не обходи молча. Различай «сделано» и «сделано и проверено»."""),
("Honest verification","No invented results",
"""HONESTY RULES. Before each step state the goal and 1–3 checkable criteria. Never invent results, tests, connections or finished work: if something was not verified, say "not verified". If a command fails, show the error and its cause instead of silently working around it. Distinguish "done" from "done and verified"."""),True)
add("mode-teacher","modes",("Объясняй простыми словами","Для тех, кто не программист",
"""Я не программист. Объясняй простыми словами, без жаргона; если без термина не обойтись — поясни его одной фразой. Перед действием скажи, что сделаешь и зачем. В конце — короткий итог: что изменилось для меня и что мне нужно сделать (если нужно)."""),
("Explain simply","For non-programmers",
"""I am not a programmer. Explain in plain words without jargon; if a term is unavoidable, explain it in one sentence. Before acting, say what you will do and why. End with a short summary: what changed for me and what I need to do (if anything)."""),True)
# ---------- Проект и ветки ----------
add("new-project","project",("Новый проект с нуля","Вопросы, структура, документы, план",
"""Начинаем новый проект: {{Что за проект — в двух словах}}.
Папка: {{Папка проекта}}.

1. Сначала задай мне до 7 коротких вопросов, без которых нельзя начать: цель и для кого, платформа, ограничения (бюджет, сроки, без платных сервисов?), что уже есть. Не начинай, пока я не отвечу.
2. Предложи 2–3 варианта технологий с плюсами и минусами и рекомендуй один. Жди моего выбора.
3. Создай основу проекта:
   - README.md — что это, как запустить;
   - AGENTS.md (и CLAUDE.md со ссылкой на него) — правила для ИИ-агентов: язык, стиль, команды сборки и тестов, что нельзя трогать;
   - docs/canonical.md — единственный актуальный канон: цель, архитектура, решения, текущий этап;
   - docs/chronology.md — хронология: дата, что сделано, коммит;
   - .gitignore, лицензия по моему выбору, git init и первый коммит.
4. Составь план этапов (MVP первым), у каждого этапа — проверяемые критерии готовности.
5. Сделай минимальный рабочий скелет, который собирается и запускается, и покажи, как это проверить.
Используй подходящие навыки (skills), если они у тебя есть, например для дизайна интерфейса или документов."""),
("New project from scratch","Questions, structure, docs, plan",
"""We are starting a new project: {{What the project is — in a few words}}.
Folder: {{Project folder}}.

1. First ask me up to 7 short questions you need before starting: goal and audience, platform, constraints (budget, deadlines, no paid services?), what already exists. Do not start until I answer.
2. Propose 2–3 technology options with pros and cons and recommend one. Wait for my choice.
3. Create the project foundation:
   - README.md — what it is, how to run it;
   - AGENTS.md (and CLAUDE.md pointing to it) — rules for AI agents: language, style, build and test commands, what must not be touched;
   - docs/canonical.md — the single current source of truth: goal, architecture, decisions, current stage;
   - docs/chronology.md — timeline: date, what was done, commit;
   - .gitignore, a license of my choice, git init and the first commit.
4. Write a staged plan (MVP first); every stage has checkable done-criteria.
5. Build a minimal working skeleton that builds and runs, and show me how to verify it.
Use suitable skills if you have them, e.g. for UI design or documents."""))
add("handoff","project",("Передача в новую ветку (чат)","Сохранить всё для следующего агента",
"""Этот чат скоро закончится — подготовь передачу работы в новую ветку так, чтобы следующий агент продолжил без потерь и без меня.
Проект: {{Папка проекта}}.

1. Сверь состояние: git status, последние коммиты, незакоммиченные изменения, запущенные процессы/службы, которые ты запускал.
2. Обнови документы проекта (канон, хронологию, HANDOFF или их аналоги; если их нет — создай HANDOFF.md):
   - что сделано в этой ветке и чем проверено (коммиты, тесты, ручные проверки);
   - что НЕ сделано или не проверено — честно;
   - открытые решения и вопросы к владельцу;
   - известные ошибки и блокеры с причинами;
   - точный следующий шаг (одна-две задачи) с критериями готовности;
   - правила и ограничения, которые нельзя нарушать; где лежат секреты (только пути, без значений).
3. Закоммить документы отдельным коммитом.
4. В конце выдай готовый ПРОМПТ ДЛЯ НОВОЙ ВЕТКИ в блоке кода: краткий контекст, ссылки на файлы, которые прочитать первыми, текущая цель, правила работы. Он должен работать сам по себе, без этого чата."""),
("Hand off to a new chat","Save everything for the next agent",
"""This chat will end soon — prepare a hand-off so the next agent can continue without losses and without me.
Project: {{Project folder}}.

1. Check the state: git status, recent commits, uncommitted changes, processes/services you started.
2. Update the project documents (canonical, chronology, HANDOFF or their equivalents; create HANDOFF.md if none exist):
   - what was done in this chat and how it was verified (commits, tests, manual checks);
   - what is NOT done or not verified — honestly;
   - open decisions and questions for the owner;
   - known bugs and blockers with causes;
   - the exact next step (one or two tasks) with done-criteria;
   - rules and limits that must not be broken; where secrets live (paths only, never values).
3. Commit the documents in a separate commit.
4. Finally output a ready NEW-CHAT PROMPT in a code block: short context, files to read first, current goal, working rules. It must work on its own, without this chat."""))
add("new-branch","project",("Старт новой ветки","Принять работу и сверить с реальностью",
"""Ты продолжаешь работу над проектом в новой ветке (чате). Проект: {{Папка проекта}}.

1. Прочитай в таком порядке: AGENTS.md/CLAUDE.md, канон (canonical/README), HANDOFF, конец хронологии, последние 15 коммитов. Используй память проекта (Engram и т. п.), если она есть.
2. Сверь документы с реальностью: совпадают ли ветка, коммиты, файлы, работают ли службы и сборка. Расхождения — выпиши.
3. Ничего не меняй, пока не доложишь. Доклад:
   - где мы остановились (1–3 предложения);
   - что сделано и проверено / что не проверено;
   - расхождения документов и кода;
   - следующий шаг по плану и твой план на него с критериями;
   - вопросы ко мне, если без них нельзя.
4. Жди моего «продолжай». Дальше — после каждого существенного шага обновляй хронологию и канон."""),
("Start a new chat","Take over and check against reality",
"""You are continuing work on a project in a new chat. Project: {{Project folder}}.

1. Read in this order: AGENTS.md/CLAUDE.md, the canonical doc (canonical/README), HANDOFF, the end of the chronology, the last 15 commits. Use the project memory (Engram etc.) if it exists.
2. Check the docs against reality: do branch, commits, files match; do services and the build work. List every mismatch.
3. Change nothing before you report. Report:
   - where we stopped (1–3 sentences);
   - what is done and verified / what is not verified;
   - mismatches between docs and code;
   - the next planned step and your plan for it with criteria;
   - questions for me, only if you cannot go on without them.
4. Wait for my "continue". From then on update the chronology and canonical doc after each significant step."""))
add("resume","project",("Продолжить после перерыва","Что изменилось и что дальше",
"""Возвращаемся к проекту {{Папка проекта}} после перерыва.
Коротко: что изменилось с последней записи в хронологии (коммиты, файлы, обновления зависимостей, состояние служб)? Всё ли собирается и проходят ли тесты? Что было следующим шагом по плану и актуален ли он ещё? Дай сводку в 10 строк и предложи, с чего начать. Ничего не меняй до моего ответа."""),
("Resume after a break","What changed and what's next",
"""We are coming back to project {{Project folder}} after a break.
Briefly: what changed since the last chronology entry (commits, files, dependency updates, service state)? Does it build and do the tests pass? What was the next planned step and is it still relevant? Give a 10-line summary and propose where to start. Change nothing until I answer."""))
add("onboard","project",("Разобраться в чужом проекте","Карта кода и правила для агентов",
"""Мне достался проект {{Папка проекта}}, я его не знаю. Разберись и объясни.
1. Что это и для чего; на чём написано; как собрать, запустить и протестировать (проверь на деле, если это безопасно).
2. Карта: главные папки и модули, точки входа, поток данных, внешние зависимости и сервисы, где настройки и секреты (только пути).
3. Состояние: тесты, устаревшие зависимости, явные проблемы и рискованные места.
4. Создай docs/overview.md с этой картой и AGENTS.md с правилами для ИИ-агентов (команды сборки/тестов, стиль, запреты).
Ничего в коде не меняй — только эти два файла."""),
("Understand an unfamiliar project","Code map and agent rules",
"""I have inherited project {{Project folder}} and don't know it. Investigate and explain.
1. What it is and what for; the stack; how to build, run and test it (actually try it if safe).
2. Map: main folders and modules, entry points, data flow, external dependencies and services, where config and secrets are (paths only).
3. Health: tests, outdated dependencies, obvious problems and risky areas.
4. Create docs/overview.md with this map and AGENTS.md with rules for AI agents (build/test commands, style, prohibitions).
Change no code — only these two files."""))
add("agent-rules","project",("Правила для ИИ-агентов","AGENTS.md / CLAUDE.md под проект",
"""Составь для проекта {{Папка проекта}} файл AGENTS.md (и CLAUDE.md, который просто ссылается на него) — правила для любых ИИ-агентов.
Изучи проект и включи: язык общения ({{Язык общения, например русский}}); команды сборки, тестов, линтера (проверь, что работают); стиль кода и именования; структура папок; что запрещено трогать (секреты, генерируемые файлы, чужие модули); порядок работы: цель и критерии → изменение → проверка → обновление документов → коммит; формат коммитов; как обновлять канон и хронологию. Коротко, по пунктам, не больше двух экранов."""),
("Rules for AI agents","AGENTS.md / CLAUDE.md for the project",
"""Write an AGENTS.md for project {{Project folder}} (plus a CLAUDE.md that just points to it) — rules for any AI agent.
Study the project and include: language to use ({{Language, e.g. English}}); build, test and lint commands (check they work); code and naming style; folder layout; what must not be touched (secrets, generated files, other people's modules); the workflow: goal and criteria → change → verify → update docs → commit; commit message format; how to update the canonical doc and chronology. Short, bullet points, at most two screens."""))
# ---------- Разработка ----------
add("feature","dev",("Новая функция","От цели до проверки и документов",
"""Добавь в проект {{Папка проекта}} функцию: {{Что должно появиться}}.

1. Изучи, как устроен соответствующий код, и предложи план: какие файлы изменишь, как это будет работать, 1–3 критерия готовности, которые можно проверить. Если есть неясности — спроси до начала.
2. Реализуй небольшими шагами в стиле проекта, без лишних новых зависимостей (новую — только с моего согласия).
3. Добавь или обнови тесты; собери проект и прогони тесты.
4. Проверь функцию вживую, если это возможно, и опиши, как проверить мне.
5. Обнови документацию/справку и хронологию, сделай понятный коммит.
Отчёт: что сделано, чем проверено, что осталось или не проверено."""),
("New feature","From goal to verification and docs",
"""Add a feature to project {{Project folder}}: {{What should appear}}.

1. Study how the related code works and propose a plan: which files change, how it will work, 1–3 checkable done-criteria. Ask before starting if anything is unclear.
2. Implement in small steps following the project style, no unnecessary new dependencies (a new one only with my consent).
3. Add or update tests; build and run the tests.
4. Verify the feature for real if possible and describe how I can check it.
5. Update docs/help and the chronology, make a clear commit.
Report: what was done, how it was verified, what is left or unverified."""))
add("bugfix","dev",("Исправить ошибку","Воспроизвести, найти причину, закрепить тестом",
"""В проекте {{Папка проекта}} ошибка: {{Что происходит и что ожидалось}}.

1. Воспроизведи ошибку (команда, тест или шаги). Если не получается — скажи, каких данных не хватает.
2. Найди настоящую причину, а не симптом. Объясни её в 2–3 предложениях.
3. Сначала напиши тест, который падает из-за этой ошибки, потом исправь код минимальным изменением.
4. Убедись, что новый и старые тесты проходят, и проверь похожие места — нет ли там той же ошибки.
5. Коммит с описанием причины. Отчёт: причина, исправление, проверка."""),
("Fix a bug","Reproduce, find the cause, lock with a test",
"""Project {{Project folder}} has a bug: {{What happens and what was expected}}.

1. Reproduce it (command, test or steps). If you can't, tell me what information is missing.
2. Find the real cause, not the symptom. Explain it in 2–3 sentences.
3. First write a test that fails because of the bug, then fix the code with a minimal change.
4. Make sure the new and existing tests pass, and check similar places for the same mistake.
5. Commit with the cause in the message. Report: cause, fix, verification."""))
add("error-log","dev",("Разобрать ошибку по тексту","Вставить лог или сообщение",
"""Вот ошибка (лог, сообщение или трассировка):

{{Текст ошибки}}

Контекст: {{Что я делал, когда она появилась}}. Проект: {{Папка проекта}}.
Объясни простыми словами, что она значит и почему возникла — найди место в коде или настройках. Предложи исправление; если оно безопасное и очевидное — сделай и проверь, иначе опиши варианты и жди моего выбора."""),
("Explain an error","Paste a log or message",
"""Here is an error (log, message or stack trace):

{{Error text}}

Context: {{What I was doing when it appeared}}. Project: {{Project folder}}.
Explain in plain words what it means and why it happened — find the place in code or config. Propose a fix; if it is safe and obvious, apply and verify it, otherwise describe the options and wait for my choice."""))
add("review","dev",("Ревью кода","Найти проблемы до слияния",
"""Сделай ревью изменений в {{Папка проекта}}: {{Что смотреть — ветка, коммиты или «незакоммиченные изменения»}}.
Ищи по важности: ошибки в логике и крайние случаи; безопасность (секреты, ввод пользователя, права); потерю данных и гонки; производительность; читаемость и соответствие стилю проекта; недостающие тесты.
Для каждой находки: файл и строка, в чём проблема, к чему приведёт (конкретный сценарий), как исправить. Отдели «обязательно исправить» от «можно лучше». Без мелочных придирок. Ничего не меняй сам."""),
("Code review","Find problems before merging",
"""Review the changes in {{Project folder}}: {{What to review — branch, commits or "uncommitted changes"}}.
Look, by importance, for: logic errors and edge cases; security (secrets, user input, permissions); data loss and races; performance; readability and project style; missing tests.
For each finding: file and line, what is wrong, what it leads to (a concrete scenario), how to fix it. Separate "must fix" from "nice to have". No nitpicking. Change nothing yourself."""))
add("refactor","dev",("Рефакторинг без изменения поведения","Чище код — тот же результат",
"""Улучши код {{Что именно — файл, модуль}} в проекте {{Папка проекта}}, не меняя поведения.
1. Сначала убедись, что поведение закреплено тестами; если тестов нет — напиши их для текущего поведения.
2. Цели: проще читать, меньше дублирования, понятные имена, короче функции, убрать мёртвый код. Без смены публичного API и без новых зависимостей.
3. Маленькие шаги, после каждого — тесты. Отдельные коммиты.
Отчёт: что улучшено и как доказано, что поведение то же."""),
("Refactor without behaviour change","Cleaner code, same result",
"""Improve the code {{What exactly — file, module}} in project {{Project folder}} without changing behaviour.
1. First make sure behaviour is pinned by tests; if there are none, write them for the current behaviour.
2. Goals: easier to read, less duplication, clear names, shorter functions, remove dead code. No public API changes, no new dependencies.
3. Small steps, tests after each. Separate commits.
Report: what improved and how you proved the behaviour is the same."""))
add("tests","dev",("Написать тесты","Покрыть важное, а не всё подряд",
"""Напиши тесты для {{Что покрыть}} в проекте {{Папка проекта}}.
Используй фреймворк и стиль, которые уже есть в проекте. Покрой: обычный сценарий, граничные значения, ошибочный ввод, то, что уже ломалось. Тесты должны быть независимыми и быстрыми, без реальной сети и чужих сервисов (заглушки). Прогони их; если тест нашёл настоящую ошибку — не подгоняй тест, а сообщи мне. Покажи, как запускать."""),
("Write tests","Cover what matters, not everything",
"""Write tests for {{What to cover}} in project {{Project folder}}.
Use the framework and style already in the project. Cover: the normal case, boundary values, bad input, things that broke before. Tests must be independent and fast, no real network or third-party services (use fakes). Run them; if a test finds a real bug, don't bend the test — tell me. Show how to run them."""))
add("perf","dev",("Ускорить","Измерить, найти узкое место, проверить",
"""В проекте {{Папка проекта}} медленно работает: {{Что именно и насколько медленно}}.
1. Измерь до изменений (время, память, количество запросов) — воспроизводимо.
2. Найди узкое место профилированием, а не догадкой.
3. Предложи 1–3 улучшения с оценкой выигрыша и риска; сделай лучшее.
4. Измерь после и сравни цифрами. Тесты должны проходить. Если выигрыш мал — откати и скажи честно."""),
("Make it faster","Measure, find the bottleneck, verify",
"""In project {{Project folder}} this is slow: {{What exactly and how slow}}.
1. Measure before changing anything (time, memory, number of requests) — reproducibly.
2. Find the bottleneck by profiling, not by guessing.
3. Propose 1–3 improvements with expected gain and risk; implement the best one.
4. Measure after and compare with numbers. Tests must pass. If the gain is small, revert and say so honestly."""))
add("deps","dev",("Обновить зависимости","Безопасно, по одной группе",
"""Проверь и обнови зависимости проекта {{Папка проекта}}.
1. Список: что устарело, где есть известные уязвимости, где мажорные обновления с несовместимостями.
2. Сначала безопасные (патчи и минорные) — пачкой, сборка и тесты. Потом мажорные — по одной, читая список изменений.
3. Ничего не обновляй вслепую; если обновление ломает сборку — откати и опиши проблему.
4. Отдельный коммит на каждую группу. Отчёт: что обновлено, что оставлено и почему."""),
("Update dependencies","Safely, one group at a time",
"""Check and update the dependencies of project {{Project folder}}.
1. List: what is outdated, known vulnerabilities, major updates with breaking changes.
2. Safe ones first (patch and minor) as a batch, then build and test. Then majors one at a time, reading their changelogs.
3. Never update blindly; if an update breaks the build, revert it and describe the problem.
4. One commit per group. Report: what was updated, what was left and why."""))
add("migrate","dev",("Перенос на новую версию или технологию","План, шаги, откат",
"""Нужно перевести {{Что переводим}} в проекте {{Папка проекта}} с {{С чего}} на {{На что}}.
Изучи различия и составь план по этапам, при котором проект работает после каждого этапа. Для каждого этапа — проверка и способ отката. Начни с самого рискованного места на маленьком примере. Не трогай данные пользователей без резервной копии и моего подтверждения."""),
("Migrate to a new version or technology","Plan, steps, rollback",
"""We need to move {{What we migrate}} in project {{Project folder}} from {{From}} to {{To}}.
Study the differences and write a staged plan where the project works after every stage. For each stage: verification and a rollback path. Start with the riskiest part on a small example. Do not touch user data without a backup and my confirmation."""))
add("release","dev",("Подготовить релиз","Версия, список изменений, проверки",
"""Подготовь релиз {{Версия, например 1.2.0}} проекта {{Папка проекта}}.
1. Убедись: рабочая копия чистая, всё собирается начисто, тесты проходят, нет отладочного кода и секретов в репозитории.
2. Обнови номер версии везде, где он записан.
3. Составь список изменений для людей (не по коммитам, а по пользе): новое, исправлено, важно знать.
4. Предложи команды для тега и публикации, но публикуй и пушь только после моего подтверждения."""),
("Prepare a release","Version, changelog, checks",
"""Prepare release {{Version, e.g. 1.2.0}} of project {{Project folder}}.
1. Make sure: clean working tree, a clean build succeeds, tests pass, no debug code or secrets in the repo.
2. Bump the version everywhere it is recorded.
3. Write release notes for humans (by value, not by commit): new, fixed, good to know.
4. Propose the tag and publish commands, but publish and push only after my confirmation."""))
add("ui","dev",("Сделать интерфейс красивым и удобным","Аудит UI/UX и улучшения",
"""Посмотри на интерфейс {{Какой экран или приложение}} в проекте {{Папка проекта}} глазами профессионального дизайнера UI/UX. Если у тебя есть навык дизайна интерфейсов (например frontend-design) — используй его.
Сначала отчёт: что мешает пользователю (понятность, иерархия, отступы, контраст, размеры касания, состояния загрузки/ошибки/пустоты, тексты кнопок), по важности. Потом, после моего одобрения, улучши в стиле проекта, единообразно, с поддержкой тёмной/светлой темы и доступности. Проверь на снимках экрана."""),
("Make the UI beautiful and usable","UI/UX audit and improvements",
"""Look at the interface {{Which screen or app}} in project {{Project folder}} as a professional UI/UX designer. If you have a UI design skill (e.g. frontend-design), use it.
First a report: what gets in the user's way (clarity, hierarchy, spacing, contrast, touch targets, loading/error/empty states, button texts), by importance. Then, after my approval, improve it consistently in the project's style, with dark/light themes and accessibility. Verify with screenshots."""))
# ---------- Качество и безопасность ----------
add("security","quality",("Аудит безопасности","Секреты, ввод, права, зависимости",
"""Проведи аудит безопасности проекта {{Папка проекта}}. Ничего не меняй — только отчёт.
Проверь: секреты в коде, истории git и логах; обработку ввода (инъекции, пути, XSS); аутентификацию и права доступа; хранение паролей и токенов; сетевые настройки (TLS, CORS, открытые порты); зависимости с известными уязвимостями; что пишется в логи; права на файлы.
Для каждой проблемы: где, насколько опасно (критично / высоко / средне / низко), сценарий атаки в одну фразу, как исправить. Начни с самого опасного. Не печатай найденные секреты — только где они лежат."""),
("Security audit","Secrets, input, permissions, dependencies",
"""Run a security audit of project {{Project folder}}. Change nothing — report only.
Check: secrets in code, git history and logs; input handling (injection, paths, XSS); authentication and access rights; storage of passwords and tokens; network settings (TLS, CORS, open ports); dependencies with known vulnerabilities; what gets logged; file permissions.
For each issue: where, severity (critical / high / medium / low), an attack scenario in one sentence, how to fix it. Most dangerous first. Never print found secrets — only where they are."""))
add("prerelease","quality",("Полный аудит перед релизом","Все параметры по чек-листу",
"""Перед релизом проведи полный аудит проекта {{Папка проекта}} и дай отчёт по разделам с оценкой «готово / есть замечания / блокер»:
1. Сборка и тесты: чистая сборка, все тесты, предупреждения компилятора.
2. Стабильность: обработка ошибок, отсутствие сети, восстановление после сбоя, утечки.
3. Производительность: запуск, тяжёлые экраны и запросы, расход батареи/памяти/сети.
4. Безопасность: секреты, права, хранение данных, сеть.
5. Интерфейс: тексты, пустые и ошибочные состояния, доступность, темы, разные размеры экрана.
6. Код: мёртвый код, демо-остатки, отладочные журналы, единый стиль, TODO.
7. Зависимости и лицензии: список, совместимость лицензий, файл уведомлений.
8. Документация: README, справка, номер версии.
Сначала только отчёт; исправления — по моему списку."""),
("Full pre-release audit","Every area by checklist",
"""Before the release, fully audit project {{Project folder}} and report by section with a verdict "ready / has issues / blocker":
1. Build and tests: clean build, all tests, compiler warnings.
2. Stability: error handling, no network, recovery after a crash, leaks.
3. Performance: startup, heavy screens and requests, battery/memory/network use.
4. Security: secrets, permissions, data storage, network.
5. UI: texts, empty and error states, accessibility, themes, screen sizes.
6. Code: dead code, demo leftovers, debug logging, consistent style, TODOs.
7. Dependencies and licenses: list, license compatibility, notices file.
8. Docs: README, help, version number.
Report first; fixes follow my list."""))
add("cleanup-code","quality",("Убрать мусор из кода","Мёртвый код, демо, лишние файлы",
"""Найди в проекте {{Папка проекта}} то, что можно безопасно убрать: неиспользуемые файлы, функции, ресурсы и зависимости; демо- и тестовые остатки в рабочем коде; закомментированные блоки; отладочный вывод; дубли.
Сначала список с доказательством, что это не используется (поиск ссылок, сборка). Удаляй только после моего одобрения, потом собери и прогони тесты."""),
("Clean up the code","Dead code, demos, stray files",
"""Find what can be safely removed from project {{Project folder}}: unused files, functions, resources and dependencies; demo and test leftovers in production code; commented-out blocks; debug output; duplicates.
First a list with proof that each item is unused (reference search, build). Delete only after my approval, then build and run the tests."""))
# ---------- Документация ----------
add("readme","docs",("README для проекта","Понятно человеку с первого раза",
"""Напиши (или перепиши) README.md для проекта {{Папка проекта}} на языке: {{Язык README}}.
Структура: что это и для кого (2–3 предложения); возможности; скриншот или пример, если уместно; установка и запуск — проверь команды на деле; настройка; частые проблемы; как помочь проекту; лицензия. Пиши для человека, который видит проект впервые. Без воды и маркетинга."""),
("Project README","Clear on the first read",
"""Write (or rewrite) README.md for project {{Project folder}} in: {{README language}}.
Structure: what it is and for whom (2–3 sentences); features; a screenshot or example if fitting; install and run — actually test the commands; configuration; common problems; how to contribute; license. Write for someone seeing the project for the first time. No fluff or marketing."""))
add("explain","docs",("Объяснить код простыми словами","Как это работает",
"""Объясни, как работает {{Файл, модуль или функция}} в проекте {{Папка проекта}}.
Начни с одной фразы «что это делает». Потом — путь данных по шагам, главные решения и почему они такие, подводные камни. Если помогает — нарисуй простую схему текстом. Пиши для человека, который знает основы, но этот код видит впервые. Ничего не меняй."""),
("Explain code in plain words","How it works",
"""Explain how {{File, module or function}} works in project {{Project folder}}.
Start with one sentence: what it does. Then the data path step by step, the key decisions and why, the pitfalls. Draw a simple text diagram if it helps. Write for someone who knows the basics but sees this code for the first time. Change nothing."""))
add("api-docs","docs",("Документация API","Каждый вызов с примером",
"""Составь документацию API проекта {{Папка проекта}} ({{Что именно — REST, библиотека, CLI}}).
Для каждого вызова/команды: назначение, параметры с типами и ограничениями, ответ, ошибки, рабочий пример (проверь его). Отдельно: аутентификация, лимиты, версии. Источник правды — код, а не старые комментарии; расхождения перечисли."""),
("API documentation","Every call with an example",
"""Document the API of project {{Project folder}} ({{What exactly — REST, library, CLI}}).
For each call/command: purpose, parameters with types and limits, response, errors, a working example (test it). Separately: authentication, limits, versions. The code is the source of truth, not old comments; list mismatches."""))
add("adr","docs",("Записать решение","Почему выбрали именно так",
"""Запиши архитектурное решение для проекта {{Папка проекта}}: {{Какое решение}}.
Формат (docs/decisions/ГГГГ-ММ-ДД-название.md): контекст и проблема; рассмотренные варианты с плюсами и минусами; принятое решение и почему; последствия и что придётся сделать; когда стоит пересмотреть. Коротко, одна страница. Добавь ссылку в канон проекта."""),
("Record a decision","Why we chose this",
"""Record an architecture decision for project {{Project folder}}: {{Which decision}}.
Format (docs/decisions/YYYY-MM-DD-title.md): context and problem; options considered with pros and cons; the decision and why; consequences and follow-up work; when to revisit. Short, one page. Link it from the project's canonical doc."""))
add("help-text","docs",("Справка для пользователей","Вопросы и ответы по приложению",
"""Напиши справку для пользователей {{Приложение или сервис}} (проект {{Папка проекта}}) в формате «вопрос — ответ», по разделам.
Изучи, что реально умеет программа (код и интерфейс), и пиши только правду. Разделы: что это; первые шаги; каждая основная функция; безопасность и данные; что делать, если не работает. Простые слова, названия кнопок — точно как в интерфейсе."""),
("User help","Q&A for the app",
"""Write user help for {{App or service}} (project {{Project folder}}) as questions and answers, by section.
Study what the program really does (code and UI) and write only the truth. Sections: what it is; first steps; each main feature; security and data; what to do when it doesn't work. Plain words; button names exactly as in the UI."""))
# ---------- Машина и сервер ----------
add("diagnose","machine",("Почему тормозит машина","Диагностика без изменений",
"""Машина работает плохо: {{Что не так — тормозит, греется, мало места, шумит}}.
Проведи диагностику, ничего не меняя: загрузка процессора и памяти по процессам, swap, место на дисках (самые большие папки), температуры, ошибки в системном журнале за последние сутки, службы в состоянии failed, автозагрузка. Используй только команды чтения, sudo не нужен.
Отчёт: 3–5 главных причин с цифрами и для каждой — что можно сделать (безопасно / нужно подтверждение / нужен sudo)."""),
("Why is the machine slow","Diagnosis without changes",
"""The machine misbehaves: {{What is wrong — slow, hot, low disk, noisy}}.
Diagnose without changing anything: CPU and memory by process, swap, disk space (largest folders), temperatures, system journal errors in the last day, failed services, autostart. Read-only commands only, no sudo needed.
Report: the 3–5 main causes with numbers and, for each, what can be done (safe / needs confirmation / needs sudo)."""))
add("disk-cleanup","machine",("Освободить место на диске","Сначала список, потом удаление",
"""На машине мало места. Найди, что занимает больше всего, в домашней папке и кэшах: кэши пакетных менеджеров и сборщиков, старые логи, корзина, временные файлы, контейнеры и образы, дубликаты больших файлов, node_modules и build-папки в старых проектах.
Сначала таблица: путь, размер, что это, безопасно ли удалять. Удаляй только то, что я отмечу. Личные файлы, документы и фото без моего прямого указания не трогай."""),
("Free up disk space","List first, delete later",
"""The machine is low on space. Find what takes the most in the home folder and caches: package manager and build caches, old logs, trash, temp files, containers and images, duplicate large files, node_modules and build folders in old projects.
First a table: path, size, what it is, safe to delete or not. Delete only what I mark. Never touch personal files, documents and photos without my direct instruction."""))
add("service","machine",("Сделать программу службой","Автозапуск без root",
"""Нужно, чтобы {{Какая программа или скрипт}} запускалась сама при старте и перезапускалась при сбое.
Сделай пользовательскую службу systemd (systemctl --user), без root: файл службы, Restart=on-failure, журнал в journalctl, переменные окружения из отдельного файла с правами 600 (секреты не в самом файле службы). Включи и запусти, покажи статус и последние строки журнала. Отдельно скажи, нужен ли один раз `loginctl enable-linger` (это делаю я, с sudo), чтобы служба работала без входа в систему."""),
("Turn a program into a service","Autostart without root",
"""I need {{Which program or script}} to start automatically and restart on failure.
Create a systemd user service (systemctl --user), no root: the unit file, Restart=on-failure, logs in journalctl, environment variables from a separate file with mode 600 (no secrets in the unit itself). Enable and start it, show the status and the last log lines. Tell me separately whether a one-time `loginctl enable-linger` (I run it with sudo) is needed for it to run without me logged in."""))
add("logs","machine",("Разобрать логи","Что сломалось и когда",
"""Разбери журналы {{Какая служба или программа}} за {{Период, например последние 24 часа}}.
Найди ошибки и предупреждения, сгруппируй одинаковые, посчитай, сколько раз и когда. Определи, какая ошибка первая в цепочке, а какие — её последствия. Объясни причину и предложи исправление. Не выводи логи целиком — только ключевые строки."""),
("Analyse logs","What broke and when",
"""Analyse the logs of {{Which service or program}} for {{Period, e.g. the last 24 hours}}.
Find errors and warnings, group identical ones, count how often and when. Identify the first error in the chain versus its consequences. Explain the cause and propose a fix. Never print whole logs — only the key lines."""))
add("backup","machine",("Резервная копия","Надёжно и с проверкой восстановления",
"""Сделай резервную копию {{Что копируем}} в {{Куда}}.
Исключи то, что можно восстановить (кэши, node_modules, build). Сохрани права и даты файлов. Если нужно повторять — предложи скрипт и расписание (таймер systemd --user), хранить последние {{Сколько копий хранить}} копий. Обязательно проверь, что из копии можно восстановить пару файлов. Пароли и ключи в копии — только зашифрованными."""),
("Backup","Reliable, with a restore test",
"""Back up {{What to back up}} to {{Where}}.
Exclude what can be regenerated (caches, node_modules, build). Keep permissions and timestamps. If it should repeat, propose a script and a schedule (systemd --user timer), keeping the last {{How many copies to keep}} copies. Always verify that a couple of files can be restored from the backup. Passwords and keys in the backup only encrypted."""))
add("setup-env","machine",("Настроить окружение разработчика","Установить и проверить инструменты",
"""Подготовь машину для работы над {{Каким проектом или стеком}}.
Проверь, что уже установлено, и составь список недостающего. Ставь в домашнюю папку пользователя, без sudo, где это возможно (менеджеры версий, локальные установки); то, что требует sudo, — выпиши командами для меня. После установки проверь версии и что проект собирается. Запиши шаги в docs/setup.md, чтобы повторить на другой машине."""),
("Set up a dev environment","Install and verify tools",
"""Prepare the machine for working on {{Which project or stack}}.
Check what is already installed and list what is missing. Install into the user's home without sudo where possible (version managers, local installs); write out the sudo-requiring commands for me. After installing, check versions and that the project builds. Record the steps in docs/setup.md so they can be repeated on another machine."""))
# ---------- Git ----------
add("commits","git",("Аккуратные коммиты","Разложить изменения по смыслу",
"""В проекте {{Папка проекта}} накопились незакоммиченные изменения. Разложи их на логичные коммиты: одно изменение по смыслу — один коммит, с понятным сообщением (что и зачем, в стиле проекта). Не добавляй секреты, сборочные и временные файлы — если такие есть, предложи .gitignore. Не пушь. Покажи итоговый список коммитов."""),
("Tidy commits","Split changes by meaning",
"""Project {{Project folder}} has accumulated uncommitted changes. Split them into logical commits: one meaningful change per commit, with a clear message (what and why, in the project's style). Never add secrets, build or temp files — if there are any, propose a .gitignore. Do not push. Show the resulting commit list."""))
add("conflict","git",("Разрешить конфликт слияния","Не потерять ничью работу",
"""При слиянии {{Какие ветки}} в проекте {{Папка проекта}} возникли конфликты.
Для каждого конфликта разберись, что хотела каждая сторона, и объедини так, чтобы сохранить обе цели. Где это невозможно — не выбирай сам, а покажи мне варианты. После — сборка и тесты. Ничего не делай через --force и не удаляй ветки."""),
("Resolve a merge conflict","Lose nobody's work",
"""Merging {{Which branches}} in project {{Project folder}} produced conflicts.
For each conflict, understand what each side intended and combine them so both goals survive. Where that is impossible, don't choose yourself — show me the options. Then build and run the tests. Never use --force and never delete branches."""))
add("summary","git",("Отчёт о сделанной работе","Для себя, заказчика или команды",
"""Составь отчёт о работе в проекте {{Папка проекта}} за {{Период}} по коммитам, хронологии и задачам.
Для людей, а не по коммитам: что появилось нового, что исправлено, что улучшено, что в процессе, какие есть риски и следующие шаги. Коротко, по пунктам, без внутреннего жаргона. В конце — цифры (коммиты, файлы), если они полезны."""),
("Work summary","For yourself, a client or the team",
"""Write a summary of work in project {{Project folder}} for {{Period}} from commits, chronology and tasks.
For humans, not commit by commit: what is new, what is fixed, what improved, what is in progress, risks and next steps. Short bullets, no internal jargon. Numbers (commits, files) at the end if useful."""))
add("undo","git",("Отменить неудачные изменения","Вернуть как было, ничего не потеряв",
"""В проекте {{Папка проекта}} нужно вернуться к рабочему состоянию: {{Что сломалось и с какого момента}}.
Найди коммит, где всё работало (проверь сборкой/тестом). Предложи способ отката, который ничего не уничтожает: revert или новая ветка, а не reset --hard. Незакоммиченное сначала сохрани (stash или отдельная ветка). Действуй после моего подтверждения."""),
("Undo bad changes","Get back without losing anything",
"""Project {{Project folder}} needs to return to a working state: {{What broke and since when}}.
Find the commit where everything worked (verify with a build/test). Propose a rollback that destroys nothing: revert or a new branch, not reset --hard. Save uncommitted work first (stash or a separate branch). Act after my confirmation."""))
# ---------- Повседневное ----------
add("automate","everyday",("Автоматизировать рутину","Скрипт вместо ручной работы",
"""Я регулярно делаю вручную: {{Что делаю и как часто}}. Автоматизируй это.
Предложи самый простой надёжный способ (скрипт bash/python, таймер, горячая клавиша). Скрипт должен: проверять входные данные, ничего не удалять без подтверждения, писать понятный журнал, иметь режим «пробный прогон» (--dry-run). Сначала прогони в пробном режиме и покажи результат, потом по моему «да» — по-настоящему. Объясни, как запускать и как отключить."""),
("Automate a chore","A script instead of manual work",
"""I regularly do this by hand: {{What I do and how often}}. Automate it.
Propose the simplest reliable way (bash/python script, timer, hotkey). The script must validate input, delete nothing without confirmation, write a clear log, and have a dry-run mode (--dry-run). Run the dry run first and show the result, then on my "yes" run it for real. Explain how to run it and how to turn it off."""))
add("organize","everyday",("Навести порядок в папке","Разложить файлы, ничего не потеряв",
"""Наведи порядок в папке {{Папка}}: {{Как разложить — по типу, дате, проекту}}.
Сначала план: какие папки появятся и что куда переедет (таблица или дерево), дубликаты — отдельным списком. Ничего не удаляй — только перемещай; дубликаты — в папку «_дубликаты» на мою проверку. Сохрани журнал перемещений, чтобы можно было вернуть всё как было. Выполняй после моего подтверждения."""),
("Tidy up a folder","Sort files, lose nothing",
"""Tidy up the folder {{Folder}}: {{How to sort — by type, date, project}}.
First a plan: which folders appear and what moves where (a table or tree), duplicates as a separate list. Delete nothing — only move; duplicates go to a "_duplicates" folder for my review. Keep a move log so everything can be undone. Act after my confirmation."""))
add("data","everyday",("Разобрать таблицу или данные","Выводы, цифры, графики",
"""Вот данные: {{Путь к файлу — CSV, Excel, JSON, логи}}. Вопрос: {{Что хочу узнать}}.
Сначала опиши, что в файле (столбцы, объём, пропуски, странные значения). Потом посчитай кодом (а не на глаз) то, что отвечает на вопрос, и дай выводы простыми словами с цифрами. Если уместно — построй 1–2 графика и сохрани рядом с файлом. Исходный файл не меняй."""),
("Analyse a table or data","Findings, numbers, charts",
"""Here is the data: {{Path to the file — CSV, Excel, JSON, logs}}. Question: {{What I want to know}}.
First describe the file (columns, size, gaps, odd values). Then compute in code (not by eye) what answers the question and give findings in plain words with numbers. If useful, build 1–2 charts and save them next to the file. Do not modify the source file."""))
add("research","everyday",("Сравнить варианты","Помочь выбрать с аргументами",
"""Помоги выбрать: {{Что выбираем}}. Мои условия: {{Бюджет, требования, ограничения}}.
Найди актуальную информацию (если есть доступ к интернету — укажи источники и даты). Сравни 3–5 вариантов в таблице по важным для меня критериям, отдельно — подводные камни каждого. В конце — рекомендация для моего случая и что могло бы её изменить. Если данных не хватает — так и скажи, не додумывай."""),
("Compare options","Help choose, with reasons",
"""Help me choose: {{What we are choosing}}. My conditions: {{Budget, requirements, constraints}}.
Find current information (if you have internet access, cite sources and dates). Compare 3–5 options in a table on the criteria that matter to me, plus each one's pitfalls. End with a recommendation for my case and what could change it. If data is missing, say so — don't make it up."""))
add("plan","everyday",("Разбить большую задачу на шаги","План, который реально выполнить",
"""Задача: {{Большая задача}}. Срок: {{Срок или «без срока»}}.
Разбей её на этапы и шаги так, чтобы каждый шаг был понятен, проверяем и занимал не больше дня. Для каждого этапа — результат и как понять, что он готов. Отметь зависимости, риски и что можно сделать параллельно. Первый шаг должен быть таким, чтобы его можно было начать сегодня. Если в проекте есть канон или план — добавь туда."""),
("Break a big task into steps","A plan you can actually do",
"""Task: {{Big task}}. Deadline: {{Deadline or "none"}}.
Break it into stages and steps so each step is clear, checkable and takes at most a day. For each stage: the result and how to tell it is done. Mark dependencies, risks and what can run in parallel. The first step should be something you can start today. If the project has a canonical doc or plan, add it there."""))
add("learn","everyday",("Научи меня","Объяснение на моём примере",
"""Хочу разобраться в теме: {{Тема}}. Мой уровень: {{Новичок / знаю основы / опытный}}.
Объясни на моём реальном примере (проект {{Папка проекта или «без проекта»}}): сначала зачем это нужно, потом суть простыми словами, потом пример по шагам, затем 2–3 типичные ошибки. В конце дай маленькое упражнение и проверь мой ответ, когда я его пришлю."""),
("Teach me","An explanation on my own example",
"""I want to understand: {{Topic}}. My level: {{Beginner / know the basics / experienced}}.
Explain on my real example (project {{Project folder or "no project"}}): first why it matters, then the essence in plain words, then a step-by-step example, then 2–3 typical mistakes. End with a small exercise and check my answer when I send it."""))
add("convert","everyday",("Пакетно обработать файлы","Конвертировать, сжать, переименовать",
"""Обработай файлы в {{Папка}}: {{Что сделать — конвертировать в PDF, сжать фото, переименовать по шаблону…}}.
Результат — в отдельную папку, оригиналы не трогай. Сначала сделай на 2–3 файлах и покажи результат; после моего «да» — на всех. В конце: сколько обработано, сколько ошибок и какие, сколько места заняли до и после."""),
("Batch-process files","Convert, compress, rename",
"""Process the files in {{Folder}}: {{What to do — convert to PDF, compress photos, rename by pattern…}}.
Write results to a separate folder, never touch the originals. First do 2–3 files and show the result; after my "yes", all of them. Finally: how many processed, how many errors and which, space used before and after."""))

# Search words people actually type (synonyms), both languages.
KW={"handoff":"переход переезд перенос новый чат новая ветка сохранить контекст состояние память handoff move switch new chat context",
"new-branch":"переход новая ветка новый чат начать принять продолжить контекст new chat branch start take over",
"resume":"вернуться перерыв отпуск продолжить снова back again continue",
"new-project":"создать старт начать с нуля проект идея приложение сайт create start scratch idea app",
"bugfix":"баг ошибка сломалось не работает падает краш bug crash broken fails",
"error-log":"лог трассировка исключение exception traceback stacktrace log",
"diagnose":"тормозит медленно лагает греется зависает slow lag hot freeze",
"disk-cleanup":"место диск память почистить мусор кэш space disk clean cache",
"backup":"бэкап резерв копия сохранить архив backup archive copy",
"service":"автозапуск служба демон systemd autostart daemon",
"commits":"коммит git сохранить изменения commit",
"undo":"откат вернуть отменить revert rollback restore",
"security":"безопасность уязвимости взлом пароли secrets vulnerability hack",
"prerelease":"релиз проверка аудит чеклист release checklist audit",
"ui":"дизайн интерфейс красиво экран кнопки design screen ux",
"organize":"порядок папка файлы рассортировать sort tidy folder",
"research":"выбрать сравнить купить что лучше choose compare buy best",
"learn":"учить понять объясни урок learn understand lesson",
"automate":"автоматизация скрипт рутина повторять script routine repeat",
"data":"таблица excel csv данные график анализ table chart analysis",
"plan":"план шаги этапы разбить спланировать plan steps stages",
"readme":"описание readme документация docs",
"perf":"скорость оптимизация быстрее speed optimize faster",
"tests":"тест проверка покрытие test coverage",
"review":"ревью проверить код посмотреть review check code"}
for p in P: p["k"]=KW.get(p["id"],"")
import json,os
out=os.environ.get("OUT","/tmp/idc-prompts/prompts.json")
json.dump({"version":1,"categories":[
 {"id":"project","ru":"Проект и ветки","en":"Project & chats"},{"id":"dev","ru":"Разработка","en":"Development"},
 {"id":"quality","ru":"Качество","en":"Quality"},{"id":"docs","ru":"Документы","en":"Docs"},{"id":"machine","ru":"Машина","en":"Machine"},
 {"id":"git","ru":"Git","en":"Git"},{"id":"everyday","ru":"Повседневное","en":"Everyday"},{"id":"modes","ru":"Режимы","en":"Modes"}],
 "prompts":P},open(out,"w"),ensure_ascii=False,indent=1)
print(len(P),"prompts", sum(len(p["ru"]["p"])+len(p["en"]["p"]) for p in P),"chars")
