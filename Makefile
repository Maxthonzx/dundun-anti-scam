.PHONY: help install dev run start stop restart status lint test invites-create invites-summary docker-build docker-up docker-down

PYTHON := $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; elif [ -x venv/bin/python ]; then echo venv/bin/python; else echo python3; fi)
SERVICE ?= wechat
COUNT ?= 1
HOURS ?= 168

help:
	@echo "常用命令："
	@echo "  make install          安装核心依赖与开发依赖"
	@echo "  make dev              前台热重载启动 FastAPI（127.0.0.1:8000）"
	@echo "  make run              前台启动 FastAPI（0.0.0.0:8000）"
	@echo "  make start            后台启动服务（默认 SERVICE=wechat，可选 backend/tunnel/wechat）"
	@echo "  make stop             停止后台服务（支持 SERVICE=backend|tunnel|wechat）"
	@echo "  make restart          重启后台服务（支持 SERVICE=backend|tunnel|wechat）"
	@echo "  make status           查看服务状态"
	@echo "  make lint             运行 ruff 代码检查"
	@echo "  make test             运行 pytest 单元测试（全 mock，不调真实付费接口）"
	@echo "  make invites-create   生成一次性邀请码（可传 COUNT=3 HOURS=168）"
	@echo "  make invites-summary  查看白名单与邀请码统计"
	@echo "  make docker-build     构建 Docker 镜像"
	@echo "  make docker-up        使用 Docker Compose 启动服务"
	@echo "  make docker-down      停止 Docker Compose 服务"

install:
	"$(PYTHON)" -m pip install -e ".[dev]"

dev:
	"$(PYTHON)" -m uvicorn main:app --reload --host 127.0.0.1 --port 8000

run:
	"$(PYTHON)" -m uvicorn main:app --host 0.0.0.0 --port 8000

start:
	"$(PYTHON)" scripts/service_manager.py start "$(SERVICE)"

stop:
	"$(PYTHON)" scripts/service_manager.py stop "$(SERVICE)"

restart:
	"$(PYTHON)" scripts/service_manager.py restart "$(SERVICE)"

status:
	"$(PYTHON)" scripts/service_manager.py status "$(SERVICE)"

lint:
	"$(PYTHON)" -m ruff check .

test:
	"$(PYTHON)" -m pytest -v

invites-create:
	"$(PYTHON)" scripts/manage_access.py create --count "$(COUNT)" --expires-hours "$(HOURS)"

invites-summary:
	"$(PYTHON)" scripts/manage_access.py summary

docker-build:
	docker compose build

docker-up:
	docker compose up -d

docker-down:
	docker compose down
