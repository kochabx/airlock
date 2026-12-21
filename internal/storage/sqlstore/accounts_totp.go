package sqlstore

import (
	"context"
	"errors"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// EnrollTOTP stores a confirmed TOTP key. It refuses to overwrite one, so
// a stolen first factor cannot replace the second; an administrator resets
// it first.
func (s *AccountStore) EnrollTOTP(ctx context.Context, username string, key []byte) error {
	stored, err := s.sealTOTP(username, key)
	if err != nil {
		return err
	}
	_, err = s.mutate(ctx, username, func(r *row) error {
		if r.Kind != broker.AccountKindUser {
			return iam.ErrAccountInvalid
		}
		if r.totp != "" {
			return iam.ErrTOTPEnrolled
		}
		r.totp = stored
		return nil
	})
	return err
}

// ResetTOTP removes a user's TOTP key and ends their sessions; they enroll
// again at the next login.
func (s *AccountStore) ResetTOTP(ctx context.Context, username string) error {
	_, err := s.mutate(ctx, username, func(r *row) error {
		if r.Kind != broker.AccountKindUser {
			return iam.ErrAccountInvalid
		}
		r.totp = ""
		r.Generation++
		return nil
	})
	return err
}

// TOTPKey returns a user's TOTP key, or nil when none is enrolled.
func (s *AccountStore) TOTPKey(ctx context.Context, username string) ([]byte, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.load(ctx, s.db, `username = $1`, username)
	if err != nil || r.totp == "" {
		return nil, err
	}
	if r.Disabled {
		return nil, iam.ErrAccountNotFound
	}
	return s.openTOTP(username, r.totp)
}

// CanEnrollTOTP reports whether TOTP keys can be stored (a sealer is set).
func (s *AccountStore) CanEnrollTOTP() bool { return s.sealer != nil }

func (s *AccountStore) sealTOTP(username string, key []byte) (string, error) {
	if len(key) < 10 {
		return "", iam.ErrAccountInvalid
	}
	if s.sealer == nil {
		return "", iam.ErrTOTPUnavailable
	}
	return s.sealer.Seal("totp:"+username, key)
}

func (s *AccountStore) openTOTP(username, stored string) ([]byte, error) {
	if s.sealer == nil {
		return nil, errors.New("reading a TOTP key requires secretKey")
	}
	return s.sealer.Open("totp:"+username, stored)
}
