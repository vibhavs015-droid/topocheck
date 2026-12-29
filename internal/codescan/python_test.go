package codescan_test

import (
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/codescan"
)

// Fixture 15: Python os.environ / os.getenv + triple-quoted docstrings & # comments
func TestScanPython_OSAndComments_Fixture15(t *testing.T) {
	src := []byte(`
"""
Module docstring mentioning os.getenv("DOCSTRING_DOUBLE_FAKE")
and os.environ["DOCSTRING_BRACKET_FAKE"].
"""
'''
os.environ.get("DOCSTRING_SINGLE_FAKE")
'''
import os

# os.getenv("HASH_COMMENT_FAKE")
a = os.getenv("REQUIRED_KEY")
b = os.getenv("OPTIONAL_KEY", "fallback")
c = os.environ["STRICT_SECRET"]
d = os.environ.get("GET_WITH_DEFAULT", "yes")
e = os.environ.get("GET_NO_DEFAULT")
`)
	refs, dyn := codescan.ScanPython("app/settings.py", src)
	if dyn {
		t.Fatal("expected hasDynamic=false")
	}
	byKey := make(map[string]codescan.Ref)
	for _, r := range refs {
		byKey[r.Key] = r
		if r.Lang != "py" {
			t.Fatalf("expected Lang=py, got %q", r.Lang)
		}
	}
	for _, want := range []string{"REQUIRED_KEY", "OPTIONAL_KEY", "STRICT_SECRET", "GET_WITH_DEFAULT", "GET_NO_DEFAULT"} {
		if _, ok := byKey[want]; !ok {
			t.Fatalf("Fixture 15 missing Python key %q in %+v", want, refs)
		}
	}
	if !byKey["OPTIONAL_KEY"].Optional || !byKey["GET_WITH_DEFAULT"].Optional {
		t.Fatalf("expected 2-arg getenv/get to have Optional=true: %+v", byKey)
	}
	if byKey["REQUIRED_KEY"].Optional || byKey["STRICT_SECRET"].Optional {
		t.Fatalf("expected required os.getenv/os.environ[] to have Optional=false: %+v", byKey)
	}
	for _, forbidden := range []string{"DOCSTRING_DOUBLE_FAKE", "DOCSTRING_BRACKET_FAKE", "DOCSTRING_SINGLE_FAKE", "HASH_COMMENT_FAKE"} {
		if _, ok := byKey[forbidden]; ok {
			t.Fatalf("Fixture 15 false positive %q extracted from comment/docstring", forbidden)
		}
	}

	// Fixture 19: dynamic Python env access
	_, dyn = codescan.ScanPython("dyn.py", []byte("import os\ndef f(k):\n    return os.environ[k]\n"))
	if !dyn {
		t.Fatal("Fixture 19: expected hasDynamic=true for os.environ[k]")
	}
}

// Fixture 16: Pydantic BaseSettings with env_prefix, alias, validation_alias, AliasChoices
func TestScanPython_PydanticBaseSettings_Fixture16(t *testing.T) {
	src := []byte(`
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class AppSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MYAPP_")

    database_url: str
    cache_ttl: int = 300
    secret_key: str = Field(..., alias="CUSTOM_SECRET")
    auth_token: str = Field(validation_alias=AliasChoices("PRIMARY_AUTH", "BACKUP_AUTH"))

class LegacySettings(BaseSettings):
    api_host: str
    class Config:
        env_prefix = "LEG_"
`)
	refs, dyn := codescan.ScanPython("config.py", src)
	if dyn {
		t.Fatal("expected hasDynamic=false for Pydantic BaseSettings")
	}
	byKey := make(map[string]codescan.Ref)
	for _, r := range refs {
		byKey[r.Key] = r
	}
	for _, want := range []string{"MYAPP_DATABASE_URL", "MYAPP_CACHE_TTL", "CUSTOM_SECRET", "PRIMARY_AUTH", "BACKUP_AUTH", "LEG_API_HOST"} {
		if _, ok := byKey[want]; !ok {
			t.Fatalf("Fixture 16 missing Pydantic key %q in %+v", want, refs)
		}
	}
	if !byKey["MYAPP_CACHE_TTL"].Optional {
		t.Fatal("defaulted Pydantic field cache_ttl = 300 must have Optional=true")
	}
	if byKey["MYAPP_DATABASE_URL"].Optional || byKey["CUSTOM_SECRET"].Optional {
		t.Fatal("required Pydantic fields must have Optional=false")
	}
}

// Fixture 17: Django environ.Env() gated on environ import
func TestScanPython_DjangoEnviron_Fixture17(t *testing.T) {
	src := []byte(`
import environ

env = environ.Env()
SECRET_KEY = env("DJANGO_SECRET_KEY")
DEBUG_MODE = env.bool("DJANGO_DEBUG_MODE", default=False)
DB_CFG = env.db("DJANGO_DATABASE_URL")
ALLOWED = env.list("DJANGO_ALLOWED_HOSTS")
`)
	refs, _ := codescan.ScanPython("settings.py", src)
	byKey := make(map[string]codescan.Ref)
	for _, r := range refs {
		byKey[r.Key] = r
	}
	for _, want := range []string{"DJANGO_SECRET_KEY", "DJANGO_DEBUG_MODE", "DJANGO_DATABASE_URL", "DJANGO_ALLOWED_HOSTS"} {
		if _, ok := byKey[want]; !ok {
			t.Fatalf("Fixture 17 missing Django environ key %q in %+v", want, refs)
		}
	}
	if !byKey["DJANGO_DEBUG_MODE"].Optional {
		t.Fatal("Django env.bool(..., default=False) must have Optional=true")
	}

	// Without environ import, bare env("FOO") must NOT trigger false positive
	noImport := []byte(`
def render(env):
    return env("NOT_AN_ENV_VAR")
`)
	refs2, _ := codescan.ScanPython("other.py", noImport)
	if len(refs2) != 0 {
		t.Fatalf("Fixture 17: bare env() without environ import must yield 0 refs, got %+v", refs2)
	}
}
