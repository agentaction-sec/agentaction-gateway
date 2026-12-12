# Procfile for cloud deployment (Render, Railway, Heroku)
# The licensing_server listens on $PORT (provided by the platform).
# Set STRIPE_WEBHOOK_SECRET, ENV=production, and BASE_URL env vars in the platform dashboard.
web: uvicorn licensing_server.app:app --host 0.0.0.0 --port $PORT
