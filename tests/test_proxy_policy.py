from packages.mcp_proxy.policy import Policy


def test_invalid_policy_fails_closed():
    assert not Policy("not a policy").valid
