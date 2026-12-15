# Участие в разработке

Для ошибки или предложения выберите [шаблон задачи](https://github.com/salilov95/Umbra/issues/new/choose). Для потенциальных уязвимостей используйте [отдельный порядок](SECURITY.md). Начать знакомство с кодом удобно с [архитектуры](docs/architecture.md).

## Запуск в Windows

Нужны Git, Python 3.10+ x64 и PowerShell. В GitHub Actions используется Python 3.13. Пример для новой локальной копии с установленным Python 3.13.

```powershell
git clone https://github.com/salilov95/Umbra.git
Set-Location Umbra
py -3.13 -m venv .build-venv
$python = ".\.build-venv\Scripts\python.exe"
& $python -m pip install pywebview==6.2.1
$env:UMBRA_HOME = "$PWD\build\test-profile"
& $python -m umbra --verbose
```

Тестовая папка отделяет данные от основного профиля. Параметры сети Windows общие. Завершите другую копию Umbra перед запуском. Для проверки интерфейса подключение к серверу не требуется. После проверки удалите переменную из текущего сеанса командой `Remove-Item Env:UMBRA_HOME`.

## Проверки

В том же сеансе PowerShell из корня проекта запустите тесты.

```powershell
& $python -m unittest discover -s tests -t .
```

Чтобы проверить реальные конфигурации Xray и sing-box, подготовьте ядра и повторите тесты. Скрипт скачивает архивы с GitHub, сверяет SHA-256 и помещает файлы в dist.

```powershell
& $python prepare_build.py
$env:XRAY_DIR = "$PWD\dist\core"
& $python -m unittest discover -s tests -t .
```

- [test_app.py](tests/test_app.py) проверяет команды, сохранение состояния и HTTP API.
- [test_links.py](tests/test_links.py) и [test_subs.py](tests/test_subs.py) проверяют разбор ссылок и подписок.
- [test_xrayconf.py](tests/test_xrayconf.py) и [test_release.py](tests/test_release.py) проверяют конфигурации, миграцию DPAPI и обработку ошибки TUN.
- [test_e2e.py](tests/test_e2e.py) требует отдельной Linux-среды с переменной XRAY_DIR и правом изменения /etc/hosts. На Windows эти проверки пропускаются. Тесты конфигурации не подтверждают прохождение реального трафика через TUN.

Для изменений интерфейса проверьте `node --check umbra/web/app.js` при наличии Node.js. Откройте обе темы, проверьте пустой и заполненный список, маленькое окно, клавиатуру и повторный запуск. Используйте демонстрационные серверы.

## Как отправить изменение

1. Обновите основную ветку через `git switch main` и `git pull --ff-only`. Создайте ветку, например `git switch -c fix/subscription-refresh`.
2. Добавьте тест, который воспроизводит ошибку. Обновите документацию, если меняется поведение.
3. Проверьте `git status --short` и `git diff --check`. Добавляйте файлы по имени. Проверьте `git diff --cached` перед коммитом.
4. В сообщении укажите суть изменения. Примеры — `fix: сохранять скрытые серверы при обновлении`, `docs: уточнить установку TUN`.
5. Отправьте ветку и откройте pull request в main. Укажите результаты проверок и известные ограничения. Проверьте, что снимки и журнал не содержат личных данных.

## Сборка и выпуск

Установите [Inno Setup 6](https://jrsoftware.org/isdl.php). В корне проекта выполните `.\build_exe.bat`, затем `.\build_installer.bat`. Первый скрипт собирает EXE и готовит ядра. Второй читает версию из [umbra/__init__.py](umbra/__init__.py) и упаковывает файлы по [Umbra.iss](installer/Umbra.iss).

Перед выпуском обновите номер версии, [историю изменений](CHANGELOG.md) и снимки интерфейса. Проверьте артефакт **umbra-windows** из успешной [сборки main](https://github.com/salilov95/Umbra/actions/workflows/build.yml). На чистой актуальной ветке main проверьте номер и отсутствие такого тега на сервере.

```powershell
$version = & $python -c "import umbra; print(umbra.__version__)"
git status -sb
git log -1 --oneline
git ls-remote --tags origin "refs/tags/v$version"
```

Если версия новая, рабочая копия чистая и проверенный коммит совпадает с HEAD, ответственный за выпуск создаёт аннотированный тег и отправляет его.

```powershell
git tag -a "v$version" -m "Umbra $version"
git push origin "refs/tags/v$version"
```

[build.yml](.github/workflows/build.yml) запускается для pull request, push в main и тегов v*. Публикация выполняется по тегу. После завершения сверьте тег, название, описание и три вложения релиза — Umbra.exe, установщик и SHA256SUMS.txt. Проверьте хеши скачанных файлов. Не перемещайте уже опубликованный тег. Служебные ветки release/0.7.0 и release/0.7.2 использовались для разовой публикации готовых артефактов.
