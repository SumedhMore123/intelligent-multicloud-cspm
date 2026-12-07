from spidy_cloud_connector_architecture import ConnectorPolicy, ConnectorRegistry, SpidyCloudConnectorArchitecture
from spidy_aws_connector import AwsReadOnlyConnector

class FakePaginator:
    def __init__(self, pages):
        self.pages = pages
    def paginate(self, **kwargs):
        return iter(self.pages)

class FakeEC2:
    def get_paginator(self, operation):
        if operation == "describe_instances":
            return FakePaginator([{"Reservations":[{"Instances":[{
                "InstanceId":"i-demo1234","InstanceType":"t3.micro",
                "State":{"Name":"running"},"VpcId":"vpc-demo","SubnetId":"subnet-demo",
                "PublicIpAddress":"203.0.113.10","Tags":[{"Key":"Name","Value":"demo"}],
                "SecurityGroups":[{"GroupId":"sg-demo1234"}]
            }]}]}])
        if operation == "describe_security_groups":
            return FakePaginator([{"SecurityGroups":[{
                "GroupId":"sg-demo1234","GroupName":"demo-sg","VpcId":"vpc-demo",
                "Description":"test SG","Tags":[],
                "IpPermissions":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,
                                  "IpRanges":[{"CidrIp":"0.0.0.0/0"}]}],
                "IpPermissionsEgress":[]
            }]}])
        raise ValueError(operation)

class FakeS3:
    def list_buckets(self):
        return {"Buckets":[{"Name":"spidy-demo-bucket","CreationDate":"2026-01-01"}]}
    def get_bucket_location(self, Bucket):
        return {"LocationConstraint":"ap-south-1"}
    def get_bucket_policy_status(self, Bucket):
        return {"PolicyStatus":{"IsPublic":True}}
    def get_bucket_acl(self, Bucket):
        return {"Grants":[{"Grantee":{"Type":"Group","URI":"http://acs.amazonaws.com/groups/global/AllUsers"}}]}
    def get_public_access_block(self, Bucket):
        return {"PublicAccessBlockConfiguration":{
            "BlockPublicAcls":False,"IgnorePublicAcls":True,
            "BlockPublicPolicy":True,"RestrictPublicBuckets":True
        }}

class FakeIAM:
    def get_paginator(self, operation):
        if operation == "list_roles":
            return FakePaginator([{"Roles":[{"RoleName":"SpidyDemoRole","Arn":"arn:aws:iam::111122223333:role/SpidyDemoRole","Tags":[]}]}])
        raise ValueError(operation)
    def get_role(self, RoleName):
        return {"Role":{"RoleName":RoleName,"Arn":f"arn:aws:iam::111122223333:role/{RoleName}",
                        "Path":"/","MaxSessionDuration":3600,
                        "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{
                            "Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"
                        }]}}}

class FakeSTS:
    def get_caller_identity(self):
        return {"Account":"111122223333","Arn":"arn:aws:iam::111122223333:user/test","UserId":"test"}

clients = {"ec2":FakeEC2(),"s3":FakeS3(),"iam":FakeIAM(),"sts":FakeSTS()}
def fake_client_factory(service, region):
    return clients[service]

connector = AwsReadOnlyConnector(
    region_name="ap-south-1",
    policy=ConnectorPolicy(),
    client_factory=fake_client_factory
)
assert connector.connect().connected is True
resources = connector.list_resources()
assert {r.resource_type for r in resources} == {"ec2_instance","ec2_security_group","s3_bucket","iam_role"}
findings = connector.list_findings()
assert any("SSH" in f.title or "administrative" in f.title for f in findings)
assert any("public" in f.title.lower() for f in findings)
assert any("wildcard principal" in f.title.lower() for f in findings)

registry = ConnectorRegistry()
registry.register(connector)
orchestrator = SpidyCloudConnectorArchitecture(registry, ConnectorPolicy())
assert len(orchestrator.inventory("AWS")) >= 4
assert len(orchestrator.findings("AWS")) >= 3
assert orchestrator.verify_audit()

try:
    connector.execute_remediation({"action":"revoke"})
except PermissionError:
    pass
else:
    raise AssertionError("AWS write API guard failed")

print("PASS: AWS 5.2 offline adapter tests.")
print("EC2 instances/security groups, S3 bucket posture, IAM trust analysis: PASS")
print("Part 5.1 registry/orchestrator compatibility: PASS")
print("Write-operation guard: PASS")
print("No real AWS account contacted; no cloud changes performed.")
