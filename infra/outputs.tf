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
