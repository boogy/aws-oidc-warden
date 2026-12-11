package cache

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type hangingClient struct{}

func (hangingClient) GetItem(ctx context.Context, _ *dynamodb.GetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hangingClient) PutItem(ctx context.Context, _ *dynamodb.PutItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hangingClient) GetObject(ctx context.Context, _ *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hangingClient) PutObject(ctx context.Context, _ *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hangingClient) DeleteObject(ctx context.Context, _ *s3.DeleteObjectInput, _ ...func(*s3.Options)) (*s3.DeleteObjectOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestRemoteCacheHungBackendReturnsWellInsideRequestBudget(t *testing.T) {
	const maxWait = 2 * time.Second
	newDDB := func() Cache {
		return &dynamoDBCache{client: hangingClient{}, tableName: "t", local: newLocalCache(10, time.Minute, backendLocal)}
	}
	newS3 := func() Cache {
		return &s3Cache{client: hangingClient{}, bucketName: "b", local: newLocalCache(10, time.Minute, backendLocal)}
	}
	tests := []struct {
		name string
		new  func() Cache
		op   func(Cache)
	}{
		{"dynamodb get", newDDB, func(c Cache) { c.Get(context.Background(), "k") }},
		{"dynamodb set", newDDB, func(c Cache) { c.Set(context.Background(), "k", testJWKS("kid"), time.Minute) }},
		{"s3 get", newS3, func(c Cache) { c.Get(context.Background(), "k") }},
		{"s3 set", newS3, func(c Cache) { c.Set(context.Background(), "k", testJWKS("kid"), time.Minute) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := tt.new()
				start := time.Now()
				tt.op(c)
				if elapsed := time.Since(start); elapsed > maxWait {
					t.Fatalf("hung backend held the call for %v, want <= %v", elapsed, maxWait)
				}
			})
		})
	}
}
