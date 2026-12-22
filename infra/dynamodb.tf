# On-demand DynamoDB table for persistent incident state & audit trail

locals {
  incidents_table_name = var.incidents_table_name != "" ? var.incidents_table_name : "aira-incidents-${var.environment}"
}

resource "aws_dynamodb_table" "incidents" {
  name         = local.incidents_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "incident_id"

  attribute {
    name = "incident_id"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  server_side_encryption {
    enabled = true
  }

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}
