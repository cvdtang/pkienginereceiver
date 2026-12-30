package pkienginereceiver

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"
)

type mount struct {
	path    string
	cluster clusterConfig
	// Mount-wide URL configuration.
	crls        crlURLs
	issuerRefs  []issuerRef
	certSerials []string

	issuers []issuer
	leafs   map[string]*certificate
}

// Optional reads of a mount.
type mountOptions struct {
	listCertificates bool
	readURLs         bool
}

// AIA templating values.
type clusterConfig struct {
	path    string
	aiaPath string
}

type issuer struct {
	id   string
	cert certificate
	// CRLs the issuer signs itself.
	crls crlURLs
	// Parent issuer copied into an intermediate mount, not reported.
	keyless bool
}

func readMount(ctx context.Context, store secretStore, path string, opts mountOptions) (*mount, error) {
	cluster, err := store.readClusterConfiguration(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("failed reading cluster config: %w", err)
	}
	if cluster == nil || cluster.Path == nil || cluster.AIAPath == nil {
		return nil, errors.New("failed reading cluster config: empty or missing path or aia_path")
	}
	m := &mount{path: path, cluster: clusterConfig{path: *cluster.Path, aiaPath: *cluster.AIAPath}}

	if opts.readURLs {
		urls, err := store.readURLConfiguration(ctx, path)
		if err != nil {
			return nil, fmt.Errorf("failed reading url config: %w", err)
		}
		if urls != nil {
			m.crls = crlURLs{base: urls.CRLDistributionPoints, delta: urls.DeltaCRLDistributionPoints, templating: urls.EnableTemplating}
		}
	}
	if opts.listCertificates {
		if m.certSerials, err = store.listCertificates(ctx, path); err != nil {
			return nil, fmt.Errorf("failed listing leaf certificates: %w", err)
		}
	}
	if m.issuerRefs, err = store.listIssuers(ctx, path); err != nil {
		return nil, fmt.Errorf("failed listing issuers: %w", err)
	}

	return m, nil
}

func readIssuer(ctx context.Context, logger *zap.Logger, store secretStore, m *mount, id string) (issuer, error) {
	data, err := store.readIssuer(ctx, m.path, id)
	if err != nil {
		return issuer{}, err
	}
	if data == nil {
		return issuer{}, errors.New("issuer not found")
	}

	iss := issuer{id: id, keyless: data.hasNoLocalKey()}
	iss.cert, err = parseCertificate(logger, data.Certificate)
	if iss.keyless {
		return iss, nil
	}
	if err != nil {
		return issuer{}, fmt.Errorf("failed processing certificate: %w", err)
	}

	urls := crlURLs{base: data.CRLDistributionPoints, delta: data.DeltaCRLDistributionPoints, templating: data.EnableAIAURLTemplating}
	// The secret store only writes the mount-wide URLs into certificates of issuers without any AIA URLs of their own,
	// so an issuer with only issuing certificate or OCSP URLs has no CRL distribution points.
	if len(urls.base)+len(urls.delta)+len(data.IssuingCertificates)+len(data.OCSPServers) == 0 {
		urls = m.crls
	}
	iss.crls = urls.resolve(id, m.cluster)

	return iss, nil
}

// Returns the stored certificates that are not the certificate of an issuer.
func (m *mount) leafSerials(logger *zap.Logger) []string {
	issuers := make(map[string]struct{}, len(m.issuerRefs))
	for _, ref := range m.issuerRefs {
		if serial, ok := normalizeSerial(ref.serial); ok {
			issuers[serial] = struct{}{}
		}
	}

	serials := make([]string, 0, len(m.certSerials))
	for _, listed := range m.certSerials {
		serial, ok := normalizeSerial(listed)
		if !ok {
			logger.Warn("invalid certificate id, skipping certificate",
				zap.String("engine.mount_path", m.path), zap.String("cert.id", listed))

			continue
		}
		if _, isIssuer := issuers[serial]; !isIssuer {
			serials = append(serials, listed)
		}
	}

	return serials
}

func readLeaf(ctx context.Context, logger *zap.Logger, store secretStore, mountPath, serial string) (certificate, error) {
	data, err := store.readCertificate(ctx, mountPath, serial)
	if err != nil {
		return certificate{}, err
	}
	if data == nil {
		return certificate{}, errors.New("certificate not found")
	}

	return parseCertificate(logger, data.Certificate)
}
