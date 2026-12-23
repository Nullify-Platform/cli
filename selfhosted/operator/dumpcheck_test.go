package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const dumpTOCFixture = ";\n; Archive created at 2026-12-17\n;     Dumped from database version: 17.12 (Debian)\n;     Dumped by pg_dump version: 17.12\n;\n" +
	"2; 3079 16391 EXTENSION - vector \n3580; 0 0 COMMENT - EXTENSION vector \n5; 3079 16400 EXTENSION - pg_stat_statements \n" +
	"4; 2615 2200 SCHEMA - public pg_database_owner\n6; 2615 16399 SCHEMA - extra owner\n218; 1259 16800 TABLE public findings owner\n219; 1259 16810 TABLE public jobs owner\n3590; 0 16800 TABLE DATA public findings owner\n3601; 0 0 ACL - SCHEMA public grantor\n"

func TestParseDumpNeeds(t *testing.T) {
	require.Equal(t, dumpNeeds{major: 17, owners: []string{"owner", "pg_database_owner"}, creators: []string{"owner"}, schemas: []string{"extra"}, extensions: []string{"vector"}}, parseDumpNeeds(dumpTOCFixture))
}

func TestCheckDumpTarget(t *testing.T) {
	for _, tt := range []struct {
		name, answer string
		want         []string
		wantErr      error
	}{
		{name: "the dump fits", answer: "17\n", want: []string{}},
		{name: "a role that the restore cannot act as", answer: "18\nrole app owns objects of the dump, and owner cannot act as it\n", want: []string{"role app owns objects of the dump, and owner cannot act as it"}},
		{name: "an older server", answer: "16\n", want: []string{"the dump is from PostgreSQL 17 and the server has version 16"}},
		{name: "no answer", wantErr: ErrCommand},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*exec*-v creators=owner -v owners=owner,pg_database_owner -v extensions=vector -v schemas=extra --dbname=nullify", out: tt.answer}})

			got, err := checkDumpTarget(t.Context(), &toolbox{k: testKube(), pod: "box"}, &chartValues{}, "nullify", dumpTOCFixture)

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr == nil {
				require.Equal(t, tt.want, got)
			}
		})
	}
}
