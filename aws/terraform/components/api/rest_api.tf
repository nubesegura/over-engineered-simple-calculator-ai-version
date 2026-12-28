# REST API of nested/api.yaml: one OpenAPI body (the one SAM generates), Regional, execute-api disabled, custom domain
# and the DNS contract that another repository reads. No web ACL, usage plan or API key.

locals {
  first_origin = "'${split(",", var.web_origin)[0]}'"

  # Gateway responses with the error shape of the contract: status (null keeps the default), code and message.
  gateway_responses = {
    DEFAULT_4XX         = [null, "INVALID_INPUT", "The request was rejected."]
    DEFAULT_5XX         = [null, "INTERNAL_ERROR", "The service could not complete the request."]
    UNAUTHORIZED        = ["401", "UNAUTHORIZED", "Authentication is required or the token is not valid."]
    ACCESS_DENIED       = ["401", "UNAUTHORIZED", "Authentication is required or the token is not valid."]
    THROTTLED           = ["429", "THROTTLED", "Too many requests. Try again shortly."]
    BAD_REQUEST_BODY    = ["400", "INVALID_INPUT", "The request body is not valid."]
    REQUEST_TOO_LARGE   = ["413", "INVALID_INPUT", "The request is too large."]
    INTEGRATION_TIMEOUT = ["504", "UPSTREAM_TIMEOUT", "The service took too long to answer."]
  }

  api_body = jsonencode({
    openapi = "3.0"
    info    = { title = local.api_name, version = "1.0" }
    servers = [{ "x-amazon-apigateway-endpoint-configuration" = { disableExecuteApiEndpoint = true } }]
    components = {
      schemas = {
        calculaterequest = {
          type                 = "object"
          required             = ["sentence", "mode"]
          additionalProperties = false
          properties = {
            sentence = { type = "string", minLength = 1, maxLength = 200 }
            mode     = { type = "string", enum = ["tool", "model"] }
          }
        }
      }
      securitySchemes = {
        CognitoAuth = {
          type                           = "apiKey"
          name                           = "Authorization"
          in                             = "header"
          "x-amazon-apigateway-authtype" = "cognito_user_pools"
          "x-amazon-apigateway-authorizer" = {
            type         = "cognito_user_pools"
            providerARNs = ["arn:${local.partition}:cognito-idp:${local.region}:${local.account_id}:userpool/${var.cognito_user_pool_id}"]
          }
        }
      }
    }
    paths = {
      "/calculate" = {
        post = {
          requestBody = {
            required = true
            content  = { "application/json" = { schema = { "$ref" = "#/components/schemas/calculaterequest" } } }
          }
          responses = {}
          security  = [{ CognitoAuth = [] }]
          "x-amazon-apigateway-integration" = {
            type       = "aws_proxy"
            httpMethod = "POST"
            uri        = "arn:${local.partition}:apigateway:${local.region}:lambda:path/2015-03-31/functions/${aws_lambda_function.api.arn}/invocations"
          }
          "x-amazon-apigateway-request-validator" = "body-only"
        }
        # The CORS preflight: a mock integration, the only method without the authorizer.
        options = {
          summary = "CORS support"
          responses = {
            "200" = {
              description = "Default response for CORS method"
              headers = {
                "Access-Control-Allow-Headers" = { schema = { type = "string" } }
                "Access-Control-Allow-Methods" = { schema = { type = "string" } }
                "Access-Control-Allow-Origin"  = { schema = { type = "string" } }
                "Access-Control-Max-Age"       = { schema = { type = "integer" } }
              }
            }
          }
          "x-amazon-apigateway-integration" = {
            type             = "mock"
            requestTemplates = { "application/json" = "{\n  \"statusCode\" : 200\n}\n" }
            responses = {
              default = {
                statusCode = "200"
                responseParameters = {
                  "method.response.header.Access-Control-Allow-Headers" = "'Content-Type,Authorization'"
                  "method.response.header.Access-Control-Allow-Methods" = "'POST,OPTIONS'"
                  "method.response.header.Access-Control-Allow-Origin"  = local.first_origin
                  "method.response.header.Access-Control-Max-Age"       = 600
                }
                responseTemplates = { "application/json" = "{}\n" }
              }
            }
          }
        }
      }
    }
    "x-amazon-apigateway-request-validators" = {
      "body-only" = { validateRequestBody = true, validateRequestParameters = false }
    }
    "x-amazon-apigateway-gateway-responses" = {
      for type, response in local.gateway_responses : type => merge(
        {
          responseParameters = { "gatewayresponse.header.Access-Control-Allow-Origin" = local.first_origin }
          # Written as text: the key order is part of the contract body.
          responseTemplates = {
            "application/json" = "{\"error\":{\"code\":\"${response[1]}\",\"message\":\"${response[2]}\",\"request_id\":\"$context.requestId\"}}"
          }
        },
        { for status in [response[0]] : "statusCode" => status if status != null },
      )
    }
  })

  access_log_format = "{\"requestId\":\"$context.requestId\",\"requestTime\":\"$context.requestTime\",\"httpMethod\":\"$context.httpMethod\",\"resourcePath\":\"$context.resourcePath\",\"status\":\"$context.status\",\"responseLength\":\"$context.responseLength\",\"integrationStatus\":\"$context.integrationStatus\",\"integrationLatency\":\"$context.integrationLatency\",\"errorMessage\":\"$context.error.message\",\"sub\":\"$context.authorizer.claims.sub\",\"wafResponseCode\":\"$context.wafResponseCode\"}"
}

resource "aws_api_gateway_rest_api" "this" {
  name                         = local.api_name
  body                         = local.api_body
  disable_execute_api_endpoint = true
  parameters                   = { endpointConfigurationTypes = "REGIONAL" }

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_lambda_permission" "api" {
  statement_id  = "AllowPostCalculateFromTheApi"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.this.execution_arn}/*/POST/calculate"
}

# Replaced only when the body changes; the new one exists before the stage moves (allowed by the plan guard).
resource "aws_api_gateway_deployment" "this" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  triggers    = { body = sha1(local.api_body) }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_cloudwatch_log_group" "access" {
  name              = "/aws/apigateway/${local.api_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}

# The name is fixed by API Gateway; created before the stage so the service never creates it without the key.
resource "aws_cloudwatch_log_group" "execution" {
  name              = "API-Gateway-Execution-Logs_${aws_api_gateway_rest_api.this.id}/${var.env_type}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}

resource "aws_api_gateway_stage" "this" {
  rest_api_id          = aws_api_gateway_rest_api.this.id
  deployment_id        = aws_api_gateway_deployment.this.id
  stage_name           = var.env_type
  xray_tracing_enabled = var.enable_xray

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.access.arn
    format          = local.access_log_format
  }

  depends_on = [aws_cloudwatch_log_group.execution]
}

resource "aws_api_gateway_method_settings" "all" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  stage_name  = aws_api_gateway_stage.this.stage_name
  method_path = "*/*"

  settings {
    logging_level          = "ERROR"
    data_trace_enabled     = false
    metrics_enabled        = true
    throttling_rate_limit  = var.api_throttling_rate_limit
    throttling_burst_limit = var.api_throttling_burst_limit
  }
}

# The certificate belongs to shared-resources; its pointer is read, never written.
data "aws_ssm_parameter" "certificate" {
  count = var.custom_domain_enabled ? 1 : 0
  name  = "/${var.context}/${var.env_type}/${var.descriptor}-certificate-arn"
}

resource "aws_api_gateway_domain_name" "this" {
  count = var.custom_domain_enabled ? 1 : 0

  domain_name              = var.api_domain_name
  regional_certificate_arn = data.aws_ssm_parameter.certificate[0].value
  security_policy          = "TLS_1_2"

  endpoint_configuration {
    types = ["REGIONAL"]
  }

  lifecycle {
    precondition {
      condition     = var.api_domain_name != ""
      error_message = "api_domain_name must not be empty when the custom domain is enabled."
    }
  }
}

resource "aws_api_gateway_base_path_mapping" "this" {
  count = var.custom_domain_enabled ? 1 : 0

  domain_name = aws_api_gateway_domain_name.this[0].domain_name
  api_id      = aws_api_gateway_rest_api.this.id
  stage_name  = aws_api_gateway_stage.this.stage_name

  # The domain never serves the stage without its throttle.
  depends_on = [aws_api_gateway_method_settings.all]
}

resource "aws_ssm_parameter" "dns_name" {
  name        = "/${var.context}/${var.env_type}/api-backends/${var.descriptor}/dns-name"
  description = "Regional domain name of the API custom domain, none while the custom domain is off"
  type        = "String"
  value       = var.custom_domain_enabled ? aws_api_gateway_domain_name.this[0].regional_domain_name : "none"
}

resource "aws_ssm_parameter" "hosted_zone_id" {
  name        = "/${var.context}/${var.env_type}/api-backends/${var.descriptor}/hosted-zone-id"
  description = "Hosted zone id of the API custom domain regional name, none while the custom domain is off"
  type        = "String"
  value       = var.custom_domain_enabled ? aws_api_gateway_domain_name.this[0].regional_zone_id : "none"
}
