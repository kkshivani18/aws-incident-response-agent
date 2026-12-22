output "runbooks_bucket_name" {
  description = "The S3 bucket name created for operational runbooks and vector cache"
  value       = aws_s3_bucket.runbooks.id
}

output "runbooks_bucket_arn" {
  description = "The ARN of the runbooks S3 bucket"
  value       = aws_s3_bucket.runbooks.arn
}

output "env_instruction" {
  description = "Configuration instruction for .env"
  value       = "Add this to your .env: S3_RUNBOOKS_BUCKET=\"${aws_s3_bucket.runbooks.id}\""
}

output "triage_readonly_role_arn" {
  description = "Least-privilege read-only IAM role ARN for the triage agent"
  value       = aws_iam_role.agent_triage_readonly.arn
}

output "remediation_gated_role_arn" {
  description = "Isolated approval-gated IAM role ARN for allow-listed remediation"
  value       = aws_iam_role.agent_remediation_gated.arn
}

output "ecs_task_execution_role_arn" {
  description = "Dedicated ECS task execution IAM role ARN (ECR pull, logs push, secret injection)"
  value       = aws_iam_role.ecs_task_execution.arn
}

output "remediation_lambda_arn" {
  description = "ARN of the approval-gated, tag-scoped remediation Lambda function"
  value       = aws_lambda_function.remediation.arn
}

output "remediation_lambda_name" {
  description = "Name of the approval-gated, tag-scoped remediation Lambda function"
  value       = aws_lambda_function.remediation.function_name
}

output "incidents_table_name" {
  description = "DynamoDB table name for persistent AIRA incident state and audit trail"
  value       = aws_dynamodb_table.incidents.name
}

output "incidents_table_arn" {
  description = "DynamoDB table ARN for persistent AIRA incident state and audit trail"
  value       = aws_dynamodb_table.incidents.arn
}

output "alarm_ingest_lambda_arn" {
  description = "ARN of the EventBridge CloudWatch Alarm ingest Lambda function"
  value       = aws_lambda_function.alarm_ingest.arn
}

output "alarm_ingest_lambda_name" {
  description = "Name of the EventBridge CloudWatch Alarm ingest Lambda function"
  value       = aws_lambda_function.alarm_ingest.function_name
}

output "alarm_event_rule_arn" {
  description = "ARN of the EventBridge rule forwarding CloudWatch ALARM transitions to AIRA"
  value       = aws_cloudwatch_event_rule.cloudwatch_alarm.arn
}

output "alarm_event_rule_name" {
  description = "Name of the EventBridge rule forwarding CloudWatch ALARM transitions to AIRA"
  value       = aws_cloudwatch_event_rule.cloudwatch_alarm.name
}

output "runtime_secret_arn" {
  description = "ARN of the Secrets Manager secret holding AIRA runtime config and API key"
  value       = aws_secretsmanager_secret.aira_runtime.arn
}

