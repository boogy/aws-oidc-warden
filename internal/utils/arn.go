package utils

import (
	"fmt"
	"strings"

	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
)

// ARNPartition returns the partition of a well-formed ARN, or "" when it has none.
func ARNPartition(arn string) string {
	rest, ok := strings.CutPrefix(arn, "arn:")
	if !ok {
		return ""
	}
	p, _, _ := strings.Cut(rest, ":")
	return p
}

// ParseRoleARN returns the account ID and role name (final path segment) of an IAM role ARN.
func ParseRoleARN(roleARN string) (account, roleName string, err error) {
	a, err := awsarn.Parse(roleARN)
	if err != nil {
		return "", "", fmt.Errorf("invalid role ARN %q: %w", roleARN, err)
	}
	if a.Service != "iam" || !strings.HasPrefix(a.Resource, "role/") {
		return "", "", fmt.Errorf("ARN is not an IAM role: %q", roleARN)
	}
	resource := strings.TrimPrefix(a.Resource, "role/") // may contain a path
	segments := strings.Split(resource, "/")
	name := segments[len(segments)-1]
	if a.AccountID == "" || name == "" {
		return "", "", fmt.Errorf("role ARN missing account or name: %q", roleARN)
	}
	return a.AccountID, name, nil
}
