# 📖 Полная инструкция по установке TSPU-Lab

## Шаг 1: Подготовка сервера
Рекомендуется Ubuntu 20.04/22.04.

## Шаг 2: Установка зависимостей
```bash
apt update && apt upgrade -y
apt install -y wireguard iptables python3-pip libnetfilter-queue-dev screen
pip3 install NetfilterQueue scapy