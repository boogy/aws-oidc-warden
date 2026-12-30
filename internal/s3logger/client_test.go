package s3logger

import (
	"testing"
	"time"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	gtvaws "github.com/boogy/aws-oidc-warden/internal/aws"
	gtvcfg "github.com/boogy/aws-oidc-warden/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadS3Client_BoundsResponseHeaderWait(t *testing.T) {
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	c, err := NewS3Logger(&gtvcfg.Config{}).loadS3Client(t.Context())
	require.NoError(t, err)
	hc, ok := c.(*s3.Client).Options().HTTPClient.(*awshttp.BuildableClient)
	require.True(t, ok)
	assert.Equal(t, 4*time.Second, hc.GetTransport().ResponseHeaderTimeout)
}

func TestLoadS3Client_SDKMessagesGoThroughLogevent(t *testing.T) {
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	c, err := NewS3Logger(&gtvcfg.Config{}).loadS3Client(t.Context())
	require.NoError(t, err)
	assert.IsType(t, gtvaws.SDKLogger{}, c.(*s3.Client).Options().Logger)
}
