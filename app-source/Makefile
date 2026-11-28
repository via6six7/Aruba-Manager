.PHONY: bootstrap preflight build up down logs ps verify scan lock-images db-backup db-restore package
bootstrap:
	./scripts/bootstrap.sh
preflight:
	./scripts/preflight.sh
build:
	docker compose build --pull
up:
	docker compose up -d

down:
	docker compose down
logs:
	docker compose logs -f --tail=200
ps:
	docker compose ps
verify:
	./scripts/verify.sh
scan:
	./scripts/security-scan.sh
lock-images:
	./scripts/lock-images.sh
db-backup:
	./scripts/backup-database.sh
db-restore:
	@test -n "$(FILE)" || { echo "usage: make db-restore FILE=backup.dump" >&2; exit 2; }
	./scripts/restore-database.sh "$(FILE)"
package:
	./scripts/package-release.sh
