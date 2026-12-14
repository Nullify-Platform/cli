package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadonlyPostgresURL(t *testing.T) {
	inPod := "postgres://nullify_readonly@nullify-postgresql:5432/nullify?sslmode=verify-full&sslrootcert=%2Fetc%2Fnullify%2Fpostgres-ca%2Fca.crt"
	tests := []struct {
		name     string
		fact     readonlyPostgresFact
		password string
		want     string
		wantErr  error
	}{
		{name: "a password role gets its password and no file of the Pods",
			fact:     readonlyPostgresFact{URL: inPod, Secret: "nullify-postgresql", PasswordKey: "readonly-password"},
			password: "p@ss/word",
			want:     "postgres://nullify_readonly:p%40ss%2Fword@nullify-postgresql:5432/nullify?sslmode=verify-full"},
		{name: "a token role gets no password",
			fact: readonlyPostgresFact{URL: "postgres://nullify_readonly@db.example.internal:5432/nullify?sslmode=require&sslcert=%2Fetc%2Fnullify%2Fpostgres-client%2Ftls.crt", TokenAuth: true},
			want: "postgres://nullify_readonly@db.example.internal:5432/nullify?sslmode=require"},
		{name: "a password role with no password",
			fact:    readonlyPostgresFact{URL: inPod, Secret: "nullify-postgresql", PasswordKey: "readonly-password"},
			wantErr: ErrSecretIncomplete},
		{name: "a URL with no role",
			fact:    readonlyPostgresFact{URL: "postgres://nullify-postgresql:5432/nullify", TokenAuth: true},
			wantErr: ErrSecretIncomplete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readonlyPostgresURL(tt.fact, []byte(tt.password))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}
