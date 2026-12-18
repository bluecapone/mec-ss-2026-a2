#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Database access helper.

A single place to open connections to the PostgreSQL container shipped with
the assignment. Connection parameters match ``postgresql/ddss-db-schema-pg.sql``.
"""

import os

import psycopg2

DB_CONFIG = {
    "user": os.environ.get("DB_USER", "ddss-database-assignment-2"),
    "password": os.environ.get("DB_PASSWORD", "ddss-database-assignment-2"),
    "host": os.environ.get("DB_HOST", "db"),
    "port": os.environ.get("DB_PORT", "5432"),
    "database": os.environ.get("DB_NAME", "ddss-database-assignment-2"),
}


def get_db():
    """Open a new connection. Callers are responsible for closing it."""
    return psycopg2.connect(**DB_CONFIG)
