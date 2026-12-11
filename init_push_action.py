#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""GitHub Actions 专用：初始漏洞库一次性推送（危急 KEV/严重/高危 全量）。
从 data/cves.db 读全部危急漏洞，跨源合并后全量推 Telegram。
"""
import os
import sys
import time
import sqlite3
from collections import defaultdict
from datetime import datetime

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import src.config as config
from src.notice import telegram as tg
from src.bean.cve_info import CST

BOT = os.environ.get('TELEGRAM_BOT_TOKEN', '').strip()
CHAT = os.environ.get('TELEGRAM_CHAT_ID', '').strip()
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'cves.db')


class TinySrc:
    def __init__(self, name):
        self._n = name
    def NAME_CH(self):
        return self._n


class TinyCve:
    def __init__(self, row):
        self.id = row['s_cves'] or ''
        self.title = row['s_title'] or ''
        self.level = row['s_level'] or ''
        self.info = row['s_info'] or ''
        self.time = row['s_time'] or ''
        self.url = row['s_url'] or ''


def main():
    if not (BOT and CHAT):
        print('ERROR: missing TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID')
        return 1

    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT s_cves, s_src, s_title, s_level, s_info, s_url, s_time "
        "FROM t_cves WHERE UPPER(s_level) IN ('KEV','CRITICAL','HIGH') "
        "ORDER BY s_time DESC"
    ).fetchall()

    distinct = set(r['s_cves'] for r in rows if r['s_cves'])
    print('raw critical rows: %d | distinct cve: %d' % (len(rows), len(distinct)))

    grouped = defaultdict(list)
    for r in rows:
        grouped[r['s_src'] or '未知来源'].append(TinyCve(r))
    cves = {TinySrc(name): items for name, items in grouped.items()}

    # 漏洞正文分片（全量）
    chunks = tg.build_chunks(cves, compact=False)

    # 头部 + AI 研判单独成片
    ai = tg._fetch_ai_from_page()
    head = ('🗂 <b>初始漏洞库 · 危急漏洞全量</b>\n'
            '范围：KEV / 严重 / 高危 · 共 %d 个 CVE · 截至 %s\n'
            % (len(distinct), datetime.now(CST).strftime('%Y-%m-%d %H:%M')))
    if ai:
        head += '\n🤖 <b>AI 研判：</b>' + tg._esc(ai)
    head += '\n<i>—— 以下为漏洞明细 ——</i>'
    chunks.insert(0, head)

    chunks = tg._renumber(chunks)
    print('total chunks: %d | sizes: %s' % (
        len(chunks), [len(c) for c in chunks]))

    # 本脚本被 workflow_dispatch 重复触发时，靠 Telegram 侧人工去重：
    # 每片带【i/N】且头部有"初始漏洞库"字样，重复推送用户一眼可辨。
    sent = 0
    for i, chunk in enumerate(chunks):
        ok = tg._send(BOT, CHAT, chunk, seq=(i + 1, len(chunks)))
        if ok:
            sent += 1
        time.sleep(0.7)
    print('SENT %d/%d' % (sent, len(chunks)))
    return 0 if sent == len(chunks) else 1


if __name__ == '__main__':
    sys.exit(main())
