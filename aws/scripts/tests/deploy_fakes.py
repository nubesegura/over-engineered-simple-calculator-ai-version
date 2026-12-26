"""In-memory stand-ins for the deploy scripts (CloudFormation stack and change set, EC2 rules, ACM). No network."""

from __future__ import annotations

from typing import Any

from fakes import FakeEc2, client_error

ROOT = "stk-useast2-oecalc-ai-dev"
NESTED = {
    "SecurityStack": "arn:aws:cloudformation:us-east-2:123456789012:stack/nested-security/1",
    "ApiStack": "arn:aws:cloudformation:us-east-2:123456789012:stack/nested-api/2",
}
OUTPUTS = {
    "ApiRegionalDomainName": "d-abc123.execute-api.us-east-2.amazonaws.com",
    "DefaultSecurityGroupId": "sg-0123456789abcdef0",
    "NatFunctionName": "fnc-useast2-oecalc-ai-nat-scheduler-dev",
}


def stack_description(status: str, outputs: dict[str, str] | None = None, protected: bool = False) -> dict[str, Any]:
    return {
        "StackStatus": status,
        "EnableTerminationProtection": protected,
        "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in (outputs or {}).items()],
    }


class FakeDeployCfn:
    """One root stack: status, outputs, one change set, stack policies and termination protection."""

    def __init__(self, status: str | None = None, changes: list[dict[str, Any]] | None = None) -> None:
        self.status = status
        self.changes = changes if changes is not None else [_change("Add", "Vpc", "AWS::EC2::VPC")]
        self.change_set_status = "CREATE_COMPLETE"
        self.reason = ""
        self.policies: dict[str, str] = {}
        self.protected = False
        self.created: list[dict[str, Any]] = []
        self.executed: list[dict[str, Any]] = []
        self.deleted_change_sets: list[dict[str, Any]] = []
        self.deleted_stacks: list[str] = []
        self.set_calls: list[str] = []
        self.break_policy_of: str | None = None  # a stack whose policy read back differs

    def describe_stacks(self, **kwargs: Any) -> dict[str, Any]:
        if self.status is None:
            raise client_error("ValidationError", f"Stack [{kwargs['StackName']}] does not exist", "DescribeStacks")
        outputs = OUTPUTS if self.status in ("CREATE_COMPLETE", "UPDATE_COMPLETE") else {}
        return {"Stacks": [stack_description(self.status, outputs, self.protected)]}

    def create_change_set(self, **kwargs: Any) -> dict[str, Any]:
        self.created.append(kwargs)
        return {}

    def describe_change_set(self, **kwargs: Any) -> dict[str, Any]:
        return {"Status": self.change_set_status, "StatusReason": self.reason, "Changes": self.changes}

    def delete_change_set(self, **kwargs: Any) -> dict[str, Any]:
        self.deleted_change_sets.append(kwargs)
        return {}

    def delete_stack(self, **kwargs: Any) -> dict[str, Any]:
        self.deleted_stacks.append(kwargs["StackName"])
        self.status = None
        return {}

    def execute_change_set(self, **kwargs: Any) -> dict[str, Any]:
        self.executed.append(kwargs)
        self.status = "CREATE_COMPLETE" if self.status in (None, "REVIEW_IN_PROGRESS") else "UPDATE_COMPLETE"
        return {}

    def update_termination_protection(self, **kwargs: Any) -> dict[str, Any]:
        self.protected = kwargs["EnableTerminationProtection"]
        return {}

    def list_stack_resources(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "StackResourceSummaries": [
                {"ResourceType": "AWS::CloudFormation::Stack", "LogicalResourceId": k, "PhysicalResourceId": v}
                for k, v in NESTED.items()
            ]
        }

    def set_stack_policy(self, **kwargs: Any) -> dict[str, Any]:
        self.set_calls.append(kwargs["StackName"])
        self.policies[kwargs["StackName"]] = kwargs["StackPolicyBody"]
        return {}

    def get_stack_policy(self, **kwargs: Any) -> dict[str, Any]:
        body = self.policies.get(kwargs["StackName"], "")
        if kwargs["StackName"] == self.break_policy_of:
            body = '{"Statement": []}'
        return {"StackPolicyBody": body}


def _change(action: str, logical: str, kind: str) -> dict[str, Any]:
    return {
        "Type": "Resource",
        "ResourceChange": {
            "Action": action,
            "LogicalResourceId": logical,
            "ResourceType": kind,
            "Replacement": "False",
        },
    }


class FakeAcm:
    """describe_certificate with one status."""

    def __init__(self, status: str = "ISSUED") -> None:
        self.status = status

    def describe_certificate(self, **kwargs: Any) -> dict[str, Any]:
        return {"Certificate": {"Status": self.status}}


class FakeRulesEc2(FakeEc2):
    """The prefix list answer plus the default security group rules."""

    def __init__(self) -> None:
        super().__init__([{"PrefixListId": "pl-0123456789abcdef0"}])
        self.rules = [
            {"SecurityGroupRuleId": "sgr-1", "IsEgress": False},
            {"SecurityGroupRuleId": "sgr-2", "IsEgress": True},
        ]
        self.revoked: list[tuple[str, list[str]]] = []
        self.tagged: list[dict[str, Any]] = []

    def describe_security_group_rules(self, **kwargs: Any) -> dict[str, Any]:
        return {"SecurityGroupRules": self.rules}

    def revoke_security_group_ingress(self, **kwargs: Any) -> dict[str, Any]:
        self.revoked.append(("ingress", kwargs["SecurityGroupRuleIds"]))
        return {}

    def revoke_security_group_egress(self, **kwargs: Any) -> dict[str, Any]:
        self.revoked.append(("egress", kwargs["SecurityGroupRuleIds"]))
        return {}

    def create_tags(self, **kwargs: Any) -> dict[str, Any]:
        self.tagged.append(kwargs)
        return {}
