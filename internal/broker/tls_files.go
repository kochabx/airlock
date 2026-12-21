package broker

// TLSFiles holds the PEM paths used by an outbound TLS client.
type TLSFiles struct {
	CAFile   string   `json:"caFile"`
	CertFile string   `json:"certFile" validate:"required_with=KeyFile"`
	KeyFile  string   `json:"keyFile" validate:"required_with=CertFile"`
	Hosts    []string `json:"hosts,omitempty" validate:"max=64,dive,required,max=253"`
}
