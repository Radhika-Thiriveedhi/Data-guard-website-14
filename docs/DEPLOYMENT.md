# Deployment Guide

Serve `wsgi:application` behind a reverse proxy with strong `DATAGUARD_SECRET_KEY` and HTTPS TLS termination.

```bash
gunicorn --bind 0.0.0.0:8000 wsgi:application
```
