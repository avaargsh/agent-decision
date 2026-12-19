package decision

import (
	"crypto/ed25519"
	"encoding/json"
	"sort"
)

const metadataTrustSnapshotSchema = "decision.metadata-receipt-trust-snapshot.v1"
const metadataTrustSnapshotDomain = "decision-metadata-receipt-trust-snapshot-v1\x00"
const maxMetadataTrustHistory = 256
const maxMetadataTrustSnapshotBytes = 8192

type metadataTrustSnapshotKey struct {
	KeyID string `json:"key_id"`
	PublicKey ed25519.PublicKey `json:"public_key"`
	State metadataReceiptKeyState `json:"state"`
}

type metadataTrustSnapshot struct {
	SchemaVersion string `json:"schema_version"`
	TenantID string `json:"tenant_id"`
	Issuer string `json:"issuer"`
	Revision uint64 `json:"revision"`
	PreviousSHA256 string `json:"previous_sha256"`
	Keys []metadataTrustSnapshotKey `json:"keys"`
}

type metadataTrustAnchor struct {
	Revision uint64
	SHA256 string
}

func encodeMetadataTrustSnapshot(trust *metadataReceiptTrust, revision uint64, previous string) ([]byte,metadataTrustAnchor,error) {
	var empty metadataTrustAnchor
	if trust==nil || revision==0 || revision>maxMetadataTrustHistory ||
		(revision==1 && previous!="") || (revision>1 && !digestRe.MatchString(previous)) {
		return nil,empty,ErrAuthorityRejected
	}
	s:=metadataTrustSnapshot{SchemaVersion:metadataTrustSnapshotSchema,TenantID:trust.tenant,Issuer:trust.issuer,Revision:revision,PreviousSHA256:previous,Keys:make([]metadataTrustSnapshotKey,0,len(trust.keys))}
	for id,key:=range trust.keys {
		s.Keys=append(s.Keys,metadataTrustSnapshotKey{KeyID:id,PublicKey:key.public,State:key.state})
	}
	sort.Slice(s.Keys,func(i,j int)bool{return s.Keys[i].KeyID<s.Keys[j].KeyID})
	raw,err:=json.Marshal(s)
	if err!=nil || len(raw)>maxMetadataTrustSnapshotBytes {
		return nil,empty,ErrAuthorityRejected
	}
	return raw,metadataTrustAnchor{Revision:revision,SHA256:acpHash(append([]byte(metadataTrustSnapshotDomain),raw...))},nil
}

func decodeMetadataTrustSnapshot(raw []byte, tenant,issuer string, anchor metadataTrustAnchor, previous string) (*metadataReceiptTrust,error) {
	var s metadataTrustSnapshot
	if !decodeACP(raw,maxMetadataTrustSnapshotBytes,&s,true) ||
		s.SchemaVersion!=metadataTrustSnapshotSchema || s.TenantID!=tenant || s.Issuer!=issuer ||
		s.Revision!=anchor.Revision || s.PreviousSHA256!=previous ||
		anchor.SHA256!=acpHash(append([]byte(metadataTrustSnapshotDomain),raw...)) {
		return nil,ErrAuthorityRejected
	}
	keys:=make([]metadataReceiptKey,0,len(s.Keys))
	for i,k:=range s.Keys {
		if k.KeyID!=acpHash(k.PublicKey) || (i>0 && s.Keys[i-1].KeyID>=k.KeyID) {
			return nil,ErrAuthorityRejected
		}
		keys=append(keys,metadataReceiptKey{public:k.PublicKey,state:k.State})
	}
	trust,err:=newMetadataReceiptTrust(tenant,issuer,keys)
	if err!=nil { return nil,err }
	_,want,err:=encodeMetadataTrustSnapshot(trust,anchor.Revision,previous)
	if err!=nil || want!=anchor { return nil,ErrAuthorityRejected }
	return trust,nil
}
