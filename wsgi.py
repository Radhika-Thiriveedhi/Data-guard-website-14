"""Production WSGI application entrypoint for DataGuard."""

from app import create_app

application = create_app()
