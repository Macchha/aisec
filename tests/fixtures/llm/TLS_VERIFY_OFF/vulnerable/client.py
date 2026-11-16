from opensearchpy import OpenSearch

client = OpenSearch(hosts=['https://search.internal:9200'], verify_certs=False)
