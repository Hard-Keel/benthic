import os

import psycopg2

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": "db.internal",
        "USER": "reports",
        "PASSWORD": "Vb7!nMq2Lx",  # expect: SECRET
    },
    "archive": {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": "archive.internal",
        "PASSWORD": os.environ["ARCHIVE_PASSWORD"],
    },
}


def connect_reports():
    return psycopg2.connect("host=db.internal dbname=reports user=reports password=Hx4!pTz9Kw")  # expect: SECRET


def connect_archive():
    return psycopg2.connect(host="archive.internal", user="archive", password=os.environ["ARCHIVE_PASSWORD"])


def connect_local():
    return psycopg2.connect("host=localhost dbname=reports user=postgres password=postgres")


PASSWORD_FIELD = "password1"
password_label = "Password2:"
