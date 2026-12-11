# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

# AWS Cost Anomaly Detection on the stack's cost, next to the module's fixed daily budget
# (app_budget_daily_usd). The budget fires on any day above a fixed amount; the monitor learns the
# stack's own weekday/weekend pattern and fires on spend well above what it expected for that day.
#
# Cost Explorer is a global service whose API lives in us-east-1, so the apply role needs ce:*
# exempted from its us-east-2-only deny (terraform/runs-on-access/runs-on-flex.tf) before this
# applies. The monitor filters on the "stack" cost allocation tag, which the module's budget and
# cost reports already use, so the tag is active and has history from 2026-11-01.

# Only the stack's own cost, by the module's cost allocation tag (cost_allocation_tag = "stack").
resource "aws_ce_anomaly_monitor" "stack" {
  name         = "${var.stack_name}-cost"
  monitor_type = "CUSTOM"

  monitor_specification = jsonencode({
    And            = null
    CostCategories = null
    Dimensions     = null
    Not            = null
    Or             = null

    Tags = {
      Key          = "stack"
      MatchOptions = ["EQUALS"]
      Values       = [var.stack_name]
    }
  })
}

# A topic of its own in us-east-2, not the module's alerts topic, whose policy the module owns.
# SNS in us-east-2 sends its mail through SES in us-east-2, whose envelope senders the
# ci-alerts list already folds and allow-lists (INFRA-28657); mail from another region would be
# held for moderation.
resource "aws_sns_topic" "cost_anomaly" {
  name = "${var.stack_name}-cost-anomaly"
}

data "aws_iam_policy_document" "cost_anomaly_topic" {
  statement {
    sid       = "CostAnomalyDetectionPublishes"
    effect    = "Allow"
    actions   = ["SNS:Publish"]
    resources = [aws_sns_topic.cost_anomaly.arn]
    principals {
      type        = "Service"
      identifiers = ["costalerts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_sns_topic_policy" "cost_anomaly" {
  arn    = aws_sns_topic.cost_anomaly.arn
  policy = data.aws_iam_policy_document.cost_anomaly_topic.json
}

# The list has to confirm this subscription once: SNS mails a confirmation link to the list.
resource "aws_sns_topic_subscription" "cost_anomaly_email" {
  topic_arn = aws_sns_topic.cost_anomaly.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Alert when an anomaly is at least 50 USD above the expected spend AND at least 40% above it.
# From the stack's daily cost reports of 2026-11-01 to 2026-12-01 (mean 81 USD, SD 35 USD;
# weekdays 93 USD, weekends 52 USD), 50 USD is about 1.5 SD, and 40% keeps a busy weekday from
# firing on a quiet-weekend baseline. Days of 150 to 240 USD, as from 2026-12-02 when Spot quota
# errors came most days, clear both. Revisit with the budget threshold once the Spot vCPU quota
# is raised.
resource "aws_ce_anomaly_subscription" "stack" {
  name             = "${var.stack_name}-cost"
  frequency        = "IMMEDIATE"
  monitor_arn_list = [aws_ce_anomaly_monitor.stack.arn]

  subscriber {
    type    = "SNS"
    address = aws_sns_topic.cost_anomaly.arn
  }

  threshold_expression {
    and {
      dimension {
        key           = "ANOMALY_TOTAL_IMPACT_ABSOLUTE"
        match_options = ["GREATER_THAN_OR_EQUAL"]
        values        = ["50"]
      }
    }
    and {
      dimension {
        key           = "ANOMALY_TOTAL_IMPACT_PERCENTAGE"
        match_options = ["GREATER_THAN_OR_EQUAL"]
        values        = ["40"]
      }
    }
  }

  depends_on = [aws_sns_topic_policy.cost_anomaly]
}
