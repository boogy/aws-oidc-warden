package cache

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// conditionalDynamoDB models PutItem's attribute_not_exists(#k) atomically, as DynamoDB does.
type conditionalDynamoDB struct {
	mu    sync.Mutex
	items map[string]map[string]ddbtypes.AttributeValue
	puts  []*dynamodb.PutItemInput
	err   error
	// landThenFail stores the item, then reports err, like a timeout after a write that landed.
	landThenFail bool
}

func (m *conditionalDynamoDB) GetItem(context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error) {
	return nil, errors.New("replay guard must not read")
}

func (m *conditionalDynamoDB) PutItem(_ context.Context, in *dynamodb.PutItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.puts = append(m.puts, in)
	if m.err != nil && !m.landThenFail {
		return nil, m.err
	}
	if m.items == nil {
		m.items = map[string]map[string]ddbtypes.AttributeValue{}
	}
	key := in.Item["Key"].(*ddbtypes.AttributeValueMemberS).Value
	cond := in.ConditionExpression != nil && *in.ConditionExpression == "attribute_not_exists(#k)" && in.ExpressionAttributeNames["#k"] == "Key"
	if old, exists := m.items[key]; exists && cond {
		ccf := &ddbtypes.ConditionalCheckFailedException{}
		if in.ReturnValuesOnConditionCheckFailure == ddbtypes.ReturnValuesOnConditionCheckFailureAllOld {
			ccf.Item = old
		}
		return nil, ccf
	}
	m.items[key] = in.Item
	if m.landThenFail {
		err := m.err
		m.landThenFail, m.err = false, nil
		return nil, err
	}
	return &dynamodb.PutItemOutput{}, nil
}

func newTestReplayGuard(m *conditionalDynamoDB) ReplayGuard {
	return NewReplayGuard(&dynamoDBCache{client: m, tableName: "test-table", local: newLocalCache(10, time.Minute, backendLocal)})
}

const (
	testIss = "https://token.actions.githubusercontent.com"
	testJTI = "jti-ZZZ-replay"
)

func TestReplayGuardConsume(t *testing.T) {
	exp := time.Unix(1_900_000_000, 0)
	tests := []struct {
		name    string
		uses    [][2]string
		wantErr []error
	}{
		{"first use passes, second is replay", [][2]string{{testIss, testJTI}, {testIss, testJTI}}, []error{nil, ErrTokenReplayed}},
		{"same jti under another issuer is distinct", [][2]string{{testIss, testJTI}, {"https://gitlab.example.com", testJTI}}, []error{nil, nil}},
		{"distinct jtis pass", [][2]string{{testIss, "a"}, {testIss, "b"}}, []error{nil, nil}},
		{"separator shift is distinct", [][2]string{{"ab", "c"}, {"a", "bc"}}, []error{nil, nil}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newTestReplayGuard(&conditionalDynamoDB{})
			for i, u := range tt.uses {
				err := g.Consume(context.Background(), u[0], u[1], exp)
				if !errors.Is(err, tt.wantErr[i]) || (tt.wantErr[i] == nil && err != nil) {
					t.Fatalf("use %d: got %v, want %v", i, err, tt.wantErr[i])
				}
			}
		})
	}
}

func TestReplayGuardItemShape(t *testing.T) {
	m := &conditionalDynamoDB{}
	exp := time.Unix(1_900_000_123, 0)
	if err := newTestReplayGuard(m).Consume(context.Background(), testIss, testJTI, exp); err != nil {
		t.Fatal(err)
	}
	in := m.puts[0]
	if got := *in.TableName; got != "test-table" {
		t.Errorf("table = %q", got)
	}
	if got := *in.ConditionExpression; got != "attribute_not_exists(#k)" {
		t.Errorf("condition = %q; Key is a DynamoDB reserved word and must go through a name placeholder", got)
	}
	if got := in.ExpressionAttributeNames["#k"]; got != "Key" {
		t.Errorf("#k = %q", got)
	}
	key := in.Item["Key"].(*ddbtypes.AttributeValueMemberS).Value
	if strings.Contains(key, testJTI) || strings.Contains(key, "githubusercontent") || !strings.HasPrefix(key, replayKeyPrefix) {
		t.Errorf("key %q must be the prefixed hash, never raw claim text", key)
	}
	if got := in.Item["TTL"].(*ddbtypes.AttributeValueMemberN).Value; got != strconv.FormatInt(exp.Unix(), 10) {
		t.Errorf("TTL = %s, want %d", got, exp.Unix())
	}
	if _, ok := in.Item["Value"]; ok {
		t.Error("a replay item must carry no Value, so it can never be read as a JWKS")
	}
}

func TestReplayGuardStoreErrorIsNotReplay(t *testing.T) {
	m := &conditionalDynamoDB{err: errors.New("ProvisionedThroughputExceeded")}
	err := newTestReplayGuard(m).Consume(context.Background(), testIss, testJTI, time.Now())
	if err == nil || errors.Is(err, ErrTokenReplayed) {
		t.Fatalf("got %v, want a non-replay store error", err)
	}
}

// An SDK retry of a write that already landed sees its own item, not a replay.
func TestReplayGuardRetryOfOwnWriteIsFirstUse(t *testing.T) {
	m := &conditionalDynamoDB{err: errors.New("timeout"), landThenFail: true}
	g := newTestReplayGuard(m).(*dynamoDBReplayGuard)
	g.client = retryOnce{m}
	if err := g.Consume(context.Background(), testIss, testJTI, time.Now()); err != nil {
		t.Fatalf("retry of own write: %v", err)
	}
	if err := g.Consume(context.Background(), testIss, testJTI, time.Now()); !errors.Is(err, ErrTokenReplayed) {
		t.Fatalf("second consume: got %v, want replay", err)
	}
}

// retryOnce resends a failed PutItem once with identical input, as the SDK retryer does.
type retryOnce struct{ *conditionalDynamoDB }

func (r retryOnce) PutItem(ctx context.Context, in *dynamodb.PutItemInput, o ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	out, err := r.conditionalDynamoDB.PutItem(ctx, in, o...)
	var ccf *ddbtypes.ConditionalCheckFailedException
	if err != nil && !errors.As(err, &ccf) {
		return r.conditionalDynamoDB.PutItem(ctx, in, o...)
	}
	return out, err
}

func TestReplayGuardConcurrentUseHasOneWinner(t *testing.T) {
	g := newTestReplayGuard(&conditionalDynamoDB{})
	var wins, replays atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			switch err := g.Consume(context.Background(), testIss, testJTI, time.Now()); {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrTokenReplayed):
				replays.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || replays.Load() != 31 {
		t.Fatalf("wins=%d replays=%d, want 1 and 31", wins.Load(), replays.Load())
	}
}

func TestNewReplayGuardOnlyForDynamoDB(t *testing.T) {
	if NewReplayGuard(NewMemoryCache()) != nil {
		t.Fatal("memory cache must not yield a replay guard")
	}
}

// Distinct pairs never share an encoding or a key, and every key has the same bounded hex shape.
func FuzzReplayKeyInjective(f *testing.F) {
	f.Add("ab", "c", "a", "bc")
	f.Add("", "x", "x", "")
	f.Add("iss\x00", "jti", "iss", "\x00jti")
	f.Fuzz(func(t *testing.T, iss1, jti1, iss2, jti2 string) {
		k1 := replayKey(iss1, jti1)
		if len(k1) != len(replayKeyPrefix)+64 || !strings.HasPrefix(k1, replayKeyPrefix) ||
			strings.Trim(k1[len(replayKeyPrefix):], "0123456789abcdef") != "" {
			t.Fatalf("key %q is not prefix+64 lowercase hex", k1)
		}
		if iss1 == iss2 && jti1 == jti2 {
			return
		}
		if bytes.Equal(replayKeyInput(iss1, jti1), replayKeyInput(iss2, jti2)) {
			t.Fatalf("(%q,%q) and (%q,%q) share an encoding", iss1, jti1, iss2, jti2)
		}
		if k1 == replayKey(iss2, jti2) {
			t.Fatalf("(%q,%q) and (%q,%q) share a key", iss1, jti1, iss2, jti2)
		}
	})
}
