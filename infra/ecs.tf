# ECS Fargate Spot + ECR + CloudWatch Logs stack for AIRA

data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

resource "aws_ecr_repository" "aira_agent" {
  name                 = "aira-agent-${var.environment}"
  image_tag_mutability = "MUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_cloudwatch_log_group" "aira_agent" {
  name              = "/ecs/aira-agent-${var.environment}"
  retention_in_days = 7

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_ecs_cluster" "aira" {
  name = "aira-cluster-${var.environment}"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_ecs_cluster_capacity_providers" "aira" {
  cluster_name       = aws_ecs_cluster.aira.name
  capacity_providers = ["FARGATE_SPOT", "FARGATE"]

  default_capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
  }
}

resource "aws_security_group" "aira_agent" {
  name        = "aira-agent-sg-${var.environment}"
  description = "Allow restricted inbound HTTP to AIRA FastAPI service and outbound HTTPS for AWS APIs."
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "AIRA FastAPI port (restricted CIDRs; defaults to VPC CIDR)"
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = length(var.allowed_ingress_cidrs) > 0 ? var.allowed_ingress_cidrs : [data.aws_vpc.default.cidr_block]
  }

  egress {
    description = "Outbound HTTPS to Bedrock, S3, CloudWatch"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_ecs_task_definition" "aira_agent" {
  family                   = "aira-agent-${var.environment}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "256"
  memory                   = "512"
  execution_role_arn       = aws_iam_role.ecs_task_execution.arn
  task_role_arn            = aws_iam_role.agent_triage_readonly.arn

  container_definitions = jsonencode([
    {
      name      = "aira-agent"
      image     = "${aws_ecr_repository.aira_agent.repository_url}:latest"
      essential = true
      portMappings = [
        {
          containerPort = 8000
          protocol      = "tcp"
        }
      ]
      environment = [
        { name = "AWS_REGION_NAME", value = var.aws_region },
        { name = "AIRA_MOCK_AWS", value = "false" },
        { name = "ECS_CLUSTER_NAME", value = var.target_cluster_name },
        { name = "REMEDIATION_LAMBDA_ARN", value = aws_lambda_function.remediation.arn },
        { name = "AIRA_APPROVED_SERVICES", value = join(",", var.approved_services) },
        { name = "AIRA_ALLOW_ALL_TAGGED_SERVICES", value = length(var.approved_services) == 0 ? "true" : "false" },
        { name = "AIRA_MANAGED_TAG_KEY", value = var.managed_tag_key },
        { name = "AIRA_MANAGED_TAG_VALUE", value = var.managed_tag_value },
        { name = "INCIDENTS_TABLE_NAME", value = aws_dynamodb_table.incidents.name },
        { name = "INCIDENT_TTL_DAYS", value = tostring(var.incident_ttl_days) }
      ]
      secrets = [
        {
          name      = "S3_RUNBOOKS_BUCKET"
          valueFrom = "${aws_secretsmanager_secret.aira_runtime.arn}:S3_RUNBOOKS_BUCKET::"
        },
        {
          name      = "AIRA_API_KEY"
          valueFrom = "${aws_secretsmanager_secret.aira_runtime.arn}:AIRA_API_KEY::"
        }
      ]
      healthCheck = {
        command     = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://localhost:8000/health')\" || exit 1"]
        interval    = 30
        timeout     = 5
        retries     = 3
        startPeriod = 10
      }
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.aira_agent.name
          "awslogs-region"        = var.aws_region
          "awslogs-stream-prefix" = "ecs"
        }
      }
    }
  ])

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

resource "aws_ecs_service" "aira_agent" {
  name            = "aira-agent-service-${var.environment}"
  cluster         = aws_ecs_cluster.aira.id
  task_definition = aws_ecs_task_definition.aira_agent.arn
  desired_count   = 0

  capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
  }

  network_configuration {
    subnets          = data.aws_subnets.default.ids
    security_groups  = [aws_security_group.aira_agent.id]
    assign_public_ip = true
  }

  tags = {
    Project     = "aws-incident-response-agent"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}
