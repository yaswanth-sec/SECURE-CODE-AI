"""Root entrypoint for SecureCode AI NavyShield."""

from backend.app import app, create_app
from backend.config import Config

if __name__ == "__main__":
    app.run(host=Config.HOST, port=Config.PORT, debug=False)
