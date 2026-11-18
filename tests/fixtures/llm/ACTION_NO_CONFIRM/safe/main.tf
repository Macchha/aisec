resource "aws_bedrockagent_agent_action_group" "orders" {
  action_group_name = "orders"
  agent_id          = aws_bedrockagent_agent.main.id
  agent_version     = "DRAFT"
  function_schema {
    member_functions {
      functions {
        name        = "get_order"
        description = "Look up an order"
      }
      functions {
        name                 = "delete_order"
        description          = "Delete an order"
        require_confirmation = "ENABLED"
      }
    }
  }
}
