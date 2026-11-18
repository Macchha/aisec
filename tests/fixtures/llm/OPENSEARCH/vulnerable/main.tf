resource "aws_opensearch_domain" "vectors" {
  domain_name = "vectors"

  access_policies = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = "es:*"
      Resource  = "*"
    }]
  })
}

resource "aws_opensearchserverless_security_policy" "net" {
  name = "net"
  type = "network"
  policy = jsonencode([{
    Rules           = [{ ResourceType = "collection", Resource = ["collection/docs"] }]
    AllowFromPublic = true
  }])
}
