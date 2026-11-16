import anthropic
import requests

resp = requests.get('https://gateway.internal/health', verify='/etc/ssl/corp-ca.pem')
