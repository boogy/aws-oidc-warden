package cache

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/google/uuid"
)

// ErrTokenReplayed reports that the issuer+jti pair was already consumed.
var ErrTokenReplayed = errors.New("token jti already used")

// replayKeyPrefix can never begin a JWKS key, which is an issuer URL.
const replayKeyPrefix = "jti#"

// ReplayGuard consumes a token's jti once; a second Consume of the same pair returns ErrTokenReplayed.
type ReplayGuard interface {
	Consume(ctx context.Context, issuer, jti string, expiresAt time.Time) error
}

// dynamoDBReplayGuard records consumed jtis in the JWKS cache table with one conditional PutItem.
type dynamoDBReplayGuard struct {
	client    dynamoDBAPI
	tableName string
}

// NewReplayGuard returns a guard sharing c's DynamoDB table, or nil when c is not the DynamoDB backend.
func NewReplayGuard(c Cache) ReplayGuard {
	d, ok := c.(*dynamoDBCache)
	if !ok {
		return nil
	}
	return &dynamoDBReplayGuard{client: d.client, tableName: d.tableName}
}

// replayKeyInput length-prefixes the issuer so no issuer/jti split of the bytes is ambiguous.
func replayKeyInput(issuer, jti string) []byte {
	b := binary.BigEndian.AppendUint64(make([]byte, 0, 8+len(issuer)+len(jti)), uint64(len(issuer)))
	return append(append(b, issuer...), jti...)
}

// replayKey hashes the pair so the key is bounded and raw claim text never lands in the table.
func replayKey(issuer, jti string) string {
	sum := sha256.Sum256(replayKeyInput(issuer, jti))
	return replayKeyPrefix + hex.EncodeToString(sum[:])
}

// Consume writes the replay item only if its key is absent; expiresAt becomes the DynamoDB TTL.
func (g *dynamoDBReplayGuard) Consume(ctx context.Context, issuer, jti string, expiresAt time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, Defaults.Timeout)
	defer cancel()

	// A unique owner lets an SDK retry of a write that already landed recognise its own item.
	owner := uuid.NewString()
	_, err := g.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(g.tableName),
		Item: map[string]types.AttributeValue{
			"Key":        &types.AttributeValueMemberS{Value: replayKey(issuer, jti)},
			"Expiration": &types.AttributeValueMemberS{Value: expiresAt.UTC().Format(time.RFC3339)},
			"TTL":        &types.AttributeValueMemberN{Value: strconv.FormatInt(expiresAt.Unix(), 10)},
			"Owner":      &types.AttributeValueMemberS{Value: owner},
		},
		ConditionExpression:                 aws.String("attribute_not_exists(#k)"),
		ExpressionAttributeNames:            map[string]string{"#k": "Key"},
		ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
	})
	if err == nil {
		return nil
	}
	if ccf, ok := errors.AsType[*types.ConditionalCheckFailedException](err); ok {
		if prev, ok := ccf.Item["Owner"].(*types.AttributeValueMemberS); ok && prev.Value == owner {
			return nil
		}
		return ErrTokenReplayed
	}
	return fmt.Errorf("replay guard write to DynamoDB table %s: %w", g.tableName, err)
}
