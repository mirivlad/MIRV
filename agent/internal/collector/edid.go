package collector

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strings"

	"github.com/mirivlad/MIRV/agent/internal/protocol"
)

var edidVendors = map[string]string{
	"ACI": "Asus", "AOC": "AOC", "ASD": "Asus", "AUO": "AU Optronics",
	"BNQ": "BenQ", "CMN": "Chimei Innolux", "DEL": "Dell", "GSM": "LG",
	"HWP": "HP", "IVM": "iiyama", "LEN": "Lenovo", "LGD": "LG Display",
	"PHC": "Philips", "SAM": "Samsung", "SDC": "Samsung Display",
	"SNY": "Sony", "VSC": "ViewSonic",
}

func parseEDID(raw []byte, connector string) (protocol.Monitor, bool) {
	if len(raw) < 128 {
		return protocol.Monitor{}, false
	}
	if raw[0] != 0x00 || raw[1] != 0xff || raw[2] != 0xff || raw[3] != 0xff ||
		raw[4] != 0xff || raw[5] != 0xff || raw[6] != 0xff || raw[7] != 0x00 {
		return protocol.Monitor{}, false
	}
	digest := sha256.Sum256(raw)
	hash := "sha256:" + hex.EncodeToString(digest[:])
	monitor := protocol.Monitor{EDIDHash: &hash}
	if connector != "" {
		monitor.Connector = cleanShort(connector)
	}
	word := binary.BigEndian.Uint16(raw[8:10])
	pnpBytes := []byte{0, 0, 0}
	for index, code := range []uint16{(word >> 10) & 0x1f, (word >> 5) & 0x1f, word & 0x1f} {
		if code >= 1 && code <= 26 {
			pnpBytes[index] = byte('A' + code - 1)
		}
	}
	pnp := strings.ToUpper(string(pnpBytes))
	if pnp[0] >= 'A' && pnp[0] <= 'Z' && pnp[1] >= 'A' && pnp[1] <= 'Z' && pnp[2] >= 'A' && pnp[2] <= 'Z' {
		if vendor, ok := edidVendors[pnp]; ok {
			monitor.Manufacturer = cleanShort(vendor)
		} else {
			monitor.Manufacturer = cleanShort(pnp)
		}
	}
	productCode := binary.LittleEndian.Uint16(raw[10:12])
	if productCode != 0 {
		code := fmt.Sprintf("%04X", productCode)
		monitor.ProductCode = &code
	}
	serial := binary.LittleEndian.Uint32(raw[12:16])
	if serial != 0 && serial != 0xffffffff {
		value := fmt.Sprintf("%08X", serial)
		monitor.SerialNumber = cleanShort(value)
	}
	if week := int(raw[16]); week >= 1 && week <= 53 {
		monitor.Week = intPtr(week)
	}
	if yearOffset := int(raw[17]); yearOffset >= 1 && yearOffset <= 250 {
		year := 1990 + yearOffset
		if year <= 2200 {
			monitor.Year = intPtr(year)
		}
	}
	widthCM, heightCM := int(raw[21]), int(raw[22])
	if widthCM > 0 && heightCM > 0 && widthCM <= 300 && heightCM <= 300 {
		diagonal := math.Sqrt(float64(widthCM*widthCM) + float64(heightCM*heightCM))
		rounded := math.Round(diagonal*10) / 10
		monitor.DiagonalCM = &rounded
	}
	for index := 0; index < 4; index++ {
		offset := 54 + index*18
		if offset+18 > 128 {
			break
		}
		descriptor := raw[offset : offset+18]
		if descriptor[0] != 0 || descriptor[1] != 0 {
			continue
		}
		tag := descriptor[3]
		text := edidDescriptorText(descriptor[5:18])
		switch tag {
		case 0xfc:
			if model := cleanShort(text); model != nil {
				monitor.Model = model
			}
		case 0xff:
			if serialText := cleanShort(text); serialText != nil && monitor.SerialNumber == nil {
				monitor.SerialNumber = serialText
			}
		}
	}
	if monitor.Model == nil && monitor.SerialNumber == nil && monitor.Manufacturer == nil && monitor.ProductCode == nil {
		return monitor, false
	}
	return monitor, true
}

func edidDescriptorText(raw []byte) string {
	end := len(raw)
	for index, b := range raw {
		if b == 0x0a || b == 0x00 {
			end = index
			break
		}
	}
	return strings.TrimSpace(string(raw[:end]))
}
