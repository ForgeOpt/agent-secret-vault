# agent-secret-vault

Минималистичное zero-knowledge хранилище секретов для ИИ-агентов (Codex CLI, Claude Code, Telegram-ботов и скриптов на сервере).

**Зачем это нужно:** когда вы даёте ИИ-агенту доступ к серверу, главная дыра безопасности — отдавать ему API-ключи, токены ботов и пароли в промпте или `.env`. С `agent-secret-vault` агент знает только **имя** записи, но никогда не видит её значение.

## Как это работает

- Все секреты шифруются через `cryptography.fernet` и лежат в каталоге с правами `0700` (`master.key` и `secrets.enc` с правами `0600`).
- Агент может запускать команды (`exec`) или HTTPS-запросы (`http`) с подстановкой секрета из хранилища.
- Если команда или API случайно вернули секрет в `stdout`/`stderr`, он автоматически заменяется на `[REDACTED]` до возврата агенту.
- Можно безопасно записать ключ в закрытый `.env`-файл (`0600`) без чтения его значения в контекст модели.

## Установка

```bash
pip install cryptography
git clone https://github.com/ForgeOpt/agent-secret-vault.git
cd agent-secret-vault
chmod +x agent_vault.py
```

## Использование

Сохранить токен (значение передаётся через `stdin`, не светится в `ps` и истории):

```bash
printf '%s' 'ваш_токен' | ./agent_vault.py put GITHUB_TOKEN
```

Проверить список имён:

```bash
./agent_vault.py list
./agent_vault.py has GITHUB_TOKEN
```

Выполнить команду с подстановкой переменной окружения (вывод автоматически очищается от секретов):

```bash
./agent_vault.py exec --env GH_TOKEN=GITHUB_TOKEN -- python3 deploy.py
```

Сделать HTTPS-запрос с Bearer-авторизацией:

```bash
./agent_vault.py http GET https://api.github.com/user --auth bearer:GITHUB_TOKEN
```

Записать секрет в `.env` (права `0600`):

```bash
./agent_vault.py write-env GITHUB_TOKEN /etc/myapp/app.env GITHUB_TOKEN
```

## Тесты

```bash
python3 -m unittest -v
```

---

Этот инструмент вырос из моей личной ИИ-Консоли в Telegram на своём VPS. Про разработку, архитектуру и реальные грабли пишу в канале [@plum_console](https://t.me/plum_console), готовая сборка с автообновлениями — [@PlumConsoleBot](https://t.me/PlumConsoleBot).
