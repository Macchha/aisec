import anthropic
import requests

resp = requests.get('https://gateway.internal/health', verify=False)
