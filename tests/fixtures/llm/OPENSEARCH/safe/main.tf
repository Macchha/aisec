resource "aws_opensearch_domain" "vectors" {
  domain_name = "vectors"

  vpc_options {
    subnet_ids = ["subnet-1"]
  }
  advanced_security_options {
    enabled = true
  }
  encrypt_at_rest {
    enabled = true
  }
  node_to_node_encryption {
    enabled = true
  }
  domain_endpoint_options {
    enforce_https = true
  }
}

resource "aws_opensearchserverless_security_policy" "net" {
  name = "net"
  type = "network"
  policy = jsonencode([{
    Rules           = [{ ResourceType = "collection", Resource = ["collection/docs"] }]
    AllowFromPublic = false
    SourceVPCEs     = ["vpce-1"]
  }])
}
