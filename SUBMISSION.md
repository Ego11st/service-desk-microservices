# Комплект исходных кодов Service Desk

Архив содержит исходные файлы итогового проекта, включая изменения рабочей копии относительно репозитория предварительной версии: https://github.com/Ego11st/service-desk-microservices.

Исходный код и конфигурация сохранены без редактирования. Для нового развёртывания используйте Docker Desktop/Engine с Linux-контейнерами, Compose, Bash, Python 3 и cryptography >= 42. Из корня проекта:

```bash
bash scripts/start.sh
docker compose exec api python auth.py bootstrap-admin --username admin
```

Доступ: https://localhost:8080, https://localhost:3000, https://localhost:15601. Подробности в README.md и docs/operations.md. Сертификаты, пароли и локальные каталоги создаются при запуске. Исторические журналы приёмки и дампы в этот архив исходного кода не входят; актуальные результаты следует получить на новом стенде штатными сценариями из docs/defense.md.

