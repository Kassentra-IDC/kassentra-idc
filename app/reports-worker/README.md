# reports-worker — отчёты об ошибках Kassentra IDC

Отдельный маленький Cloudflare Worker + D1 только для отчётов об ошибках приложения Kassentra IDC.
Никакой связи с основным сервером Kassentra IDC нет. Только бесплатный тариф Cloudflare, в рантайме
нет npm-зависимостей — один файл `src/worker.js` на чистом JavaScript.

Ничего не выложено и секреты не созданы: всё ниже делает владелец сам.

## Что внутри

- `src/worker.js` — Worker: `fetch` и `scheduled` (cron).
- `schema.sql` — таблицы и индексы D1.
- `wrangler.toml` — конфигурация с заглушкой вместо `database_id`.
- `test/worker.test.js` — тесты `node --test` с подменой D1 (встроенный `node:sqlite`, Node 22+).

## Как выложить

1. Создать базу D1 (бесплатный тариф):
   ```bash
   npx wrangler d1 create kassentra_reports
   ```
   В ответе будет `database_id`. Вписать его в `wrangler.toml` вместо `REPLACE_WITH_D1_DATABASE_ID`.
2. Применить схему:
   ```bash
   npx wrangler d1 execute kassentra_reports --remote --file=schema.sql
   ```
3. Придумать длинный ключ автора (например, `openssl rand -base64 32`) и сохранить его в менеджере паролей.
   В Worker хранится только SHA-256 ключа, без перевода строки:
   ```bash
   printf '%s' 'ВАШ_КЛЮЧ_АВТОРА' | sha256sum | awk '{print $1}'
   npx wrangler secret put AUTHOR_KEY_HASH
   ```
4. Задать секрет для HMAC адресов (суточная соль — дата в UTC внутри HMAC, сам IP не хранится):
   ```bash
   openssl rand -hex 32 | npx wrangler secret put IP_HMAC_KEY
   ```
5. Выложить:
   ```bash
   npx wrangler deploy
   ```
   Worker будет доступен по адресу `https://<имя>.workers.dev` (в `wrangler.toml` включён `workers_dev = true`,
   маршрутов и страниц нет). Этот адрес — `BuildConfig.REPORTS_URL` приложения. По умолчанию он пустой;
   при сборке можно передать `-PreportsUrl=https://<имя>.workers.dev`.
6. Проверить:
   ```bash
   curl -i -X POST https://<имя>.workers.dev/v1/reports \
     -H 'Content-Type: application/json' \
     -d '{"v":1,"type":"manual","app_version":"0.2.0","build":1,"model":"Test","android":"14","lang":"ru","message":"Проверка","entries":[]}'
   curl -i https://<имя>.workers.dev/v1/reports -H 'Authorization: Bearer ВАШ_КЛЮЧ_АВТОРА'
   ```
   Ожидаемо: POST — `202 {"ok":true}`, GET с ключом — `200 {"groups":[...]}`, без ключа — `401`.

## Как отозвать или удалить

- **Сменить ключ автора:** сгенерировать новый ключ, снова посчитать SHA-256 и выполнить
  `npx wrangler secret put AUTHOR_KEY_HASH`. Старый ключ сразу перестаёт работать. В приложении
  на телефоне ввести новый ключ: «О приложении» → долгое нажатие на номер сборки → «Ключ автора».
- **Остановить приём отчётов:** `npx wrangler delete` удаляет Worker. Дополнительно можно удалить базу:
  `npx wrangler d1 delete kassentra_reports` (все отчёты и счётчики исчезнут).
- **На телефоне:** в настройках выключить «Отправлять отчёты об ошибках» и нажать «Очистить журнал».
  При отказе автоматическая отправка не делает ни одного сетевого запроса к серверу отчётов.
- Секреты в Cloudflare удаляются перезаписью или удалением Worker; в репозиторий они не попадают.

## API

Все ответы — JSON с заголовками безопасности (`X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'`,
`Cache-Control: no-store`, `Strict-Transport-Security`). CORS нет, страниц нет, OPTIONS не разрешён.
Ошибки короткие и постоянные: `{"error":"bad_request"}`, `too_large`, `rate_limited`,
`unauthorized`, `not_found`, `method_not_allowed`, `unavailable`, `server_error`.

### POST /v1/reports

Тело — JSON не больше 32 КБ (32768 байт). Поля вне белого списка отбрасываются, неверные типы и
слишком длинные строки — `400`. Хранятся только поля из списка:

- `v` = 1, `type` = `"auto"` или `"manual"`;
- `app_version` (≤40), `build` (целое), `model` (≤80), `android` (≤40), `lang` (≤16);
- для `manual`: `message` (1..2000 знаков), необязательный `contact` (≤200);
- `entries` (до 200): `time` (мс), `kind` (`crash`, `hang`, `process_kill`, `connection`, `files`,
  `terminal`, `ai_access`), `screen` (имя экрана из enum), `exception` (класс, ≤200),
  `causes` (до 10 классов), `frames` (до 30 строк `класс.метод:строка`), `app_version`, `build`,
  `model`, `android`, `lang`, `count` (1..1000000), `first_time`, `last_time`.

Ограничения: 20 отправок в сутки с одного адреса (IP хранится только как HMAC с суточной солью,
запись удаляется через сутки), 2000 отправок в сутки всего. Группировка — по подписи
`вид + класс исключения + первые 3 своих кадра` (кадры `com.nova.*`, иначе первые 3).
Ручное сообщение прикрепляется к первой группе ошибок из `entries`; без `entries` создаётся
группа вида `manual`.

### Авторские методы

Только с заголовком `Authorization: Bearer <ключ автора>`. В секрете хранится только SHA-256 ключа;
сравнение за постоянное время; неудачные попытки ограничены (20 в сутки с адреса и 500 всего).

- `GET /v1/reports` — список групп: `id`, `kind`, `exception`, `frames`, `count`, `versions`,
  `models`, `first_seen`, `last_seen`, `resolved`, `messages` (до 20 последних).
- `GET /v1/reports/{id}` — одна группа со всеми сообщениями (до 200).
- `POST /v1/reports/{id}/resolve` — тело `{"resolved": true|false}`.
- `DELETE /v1/reports/{id}` — удалить группу, её записи и сообщения.

### Cron

`scheduled` раз в сутки удаляет записи отчётов и сообщений старше 90 дней, пустые старые группы,
истёкшие счётчики IP/суток и неудачных попыток. Содержимое отчётов не пишется в логи.

## Тесты

```bash
cd reports-worker
node --test
```

Тесты подменяют D1 обёрткой на `node:sqlite`: проверка белого списка, размера, лимитов, HMAC адреса,
группировки, сообщений, ключа, постоянных ответов, заголовков без CORS и cron-очистки.
