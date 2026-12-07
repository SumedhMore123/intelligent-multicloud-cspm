import os
from google.colab import userdata

def load_colab_secret(secret_name):
    try:
        return userdata.get(secret_name)
    except Exception:
        return None

def set_provider_environment(provider, model, api_key, timeout_seconds=45, max_retries=2, max_output_tokens=64, temperature=None):
    if provider == 'gemini':
        os.environ['GEMINI_API_KEY'] = api_key
        os.environ['GEMINI_MODEL'] = model
    elif provider == 'openai':
        os.environ['OPENAI_API_KEY'] = api_key
        os.environ['OPENAI_MODEL'] = model
    print(f'Successfully configured system environment variables for provider: {provider}')
