#############################################################################
# isolation-test security group
#
# Second access-control layer for the isolation-test population, next to its
# subnet route table (workspaces-isolation-test.tf). Outbound traffic is allowed
# only to the glgapp VPC CIDR; there are no inbound rules.
#
# Directory-level security groups are not Terraform-managed here: after apply,
# attach this group to the isolation-test directory out of band, for example
#   aws workspaces modify-workspace-creation-properties \
#     --resource-id <directory-id> \
#     --workspace-creation-properties CustomSecurityGroupId=<sg-id>
# and verify whether it applies to WorkSpaces that already exist or only to new
# ones. See https://github.com/glg/sre-roadmap/issues/2251
#
# NOTE: with outbound limited to glgapp, the WorkSpace may be unable to reach
# the internet services it needs (AWS WorkSpaces/Entra ID/Intune over the NAT
# gateway). If registration or sign-in fails, that is the first thing to check.
#############################################################################
resource "aws_security_group" "workspaces_isolation_test" {
  name        = "workspaces-isolation-test"
  description = "isolation-test WorkSpaces: outbound to glgapp VPC only, no inbound"
  vpc_id      = aws_vpc.use1.id

  tags = {
    Name = "workspaces-isolation-test"
  }
}

resource "aws_vpc_security_group_egress_rule" "workspaces_isolation_test_glgapp" {
  security_group_id = aws_security_group.workspaces_isolation_test.id
  description       = "All traffic to the glgapp us-east-1 VPC"
  ip_protocol       = "-1"
  cidr_ipv4         = local.account_vpc["glgapp_use1"]
}

output "workspaces_isolation_test_security_group_id" {
  description = "Security group to attach to the isolation-test directory."
  value       = aws_security_group.workspaces_isolation_test.id
}
