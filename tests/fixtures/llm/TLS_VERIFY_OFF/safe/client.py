from opensearchpy import OpenSearch

# Plain http to localhost is a dev setup, not a remote cleartext connection.
client = OpenSearch(hosts=['http://localhost:9200'], verify_certs=True)
