Imports System
Imports System.IO
Imports System.Text.Json

Public NotInheritable Class InvoiceInput
    Public Property DocNumber As String = ""
    Public Property LegalId As String = ""
    Public Property Currency As String = "EUR"
    ''' <summary>Gross face amount in integer minor units, decimal string.</summary>
    Public Property FaceAmount As String = ""
    ''' <summary>Financeable part in integer minor units; empty defaults to FaceAmount.</summary>
    Public Property FinancingBase As String = ""
    Public Property IssuedAt As Long
    Public Property DueAt As Long
    Public Property SellerName As String = ""
    Public Property BuyerName As String = ""
    Public Property Description As String = ""
End Class

Public NotInheritable Class RecipientKeys
    Public Property IdCom As String = ""
    Public Property X25519B64 As String = ""
    Public Property XkemB64 As String = ""

    ''' <summary>
    ''' Reads either a compact { idCom, x25519, xkem } file or a wallet contact card
    ''' (bare pack, { ace_crypto } or { profile: { ace_crypto } }). Local mode trusts this
    ''' file; the gateway verifies a signed contact card before accepting it.
    ''' </summary>
    Public Shared Function LoadFromFile(path As String) As RecipientKeys
        Using doc = JsonDocument.Parse(File.ReadAllText(path))
            Dim root = doc.RootElement
            If root.ValueKind <> JsonValueKind.Object Then Throw New InvalidDataException("recipient JSON must be an object")
            Dim pack = root
            Dim profile As JsonElement
            If root.TryGetProperty("profile", profile) AndAlso profile.ValueKind = JsonValueKind.Object Then
                pack = profile
            End If
            Dim cryptoPack As JsonElement
            If pack.ValueKind = JsonValueKind.Object AndAlso pack.TryGetProperty("ace_crypto", cryptoPack) AndAlso cryptoPack.ValueKind = JsonValueKind.Object Then
                pack = cryptoPack
            End If
            Dim keys As New RecipientKeys With {
                .IdCom = JsonString(pack, "idCom", "id_com").Trim().ToLowerInvariant(),
                .X25519B64 = JsonString(pack, "x25519", "x25519_b64").Trim(),
                .XkemB64 = JsonString(pack, "xkem", "xkem_b64").Trim()
            }
            If keys.IdCom.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then keys.IdCom = keys.IdCom.Substring(2)
            If keys.IdCom.Length <> 64 Then Throw New InvalidDataException("recipient idCom must be 32 bytes of hex")
            For Each c In keys.IdCom
                Dim isHex = (c >= "0"c AndAlso c <= "9"c) OrElse (c >= "a"c AndAlso c <= "f"c)
                If Not isHex Then Throw New InvalidDataException("recipient idCom must be lowercase 32-byte hex")
            Next
            If keys.X25519B64 = "" OrElse keys.XkemB64 = "" Then
                Throw New InvalidDataException("recipient JSON needs x25519 and xkem Base64 keys")
            End If
            Return keys
        End Using
    End Function
End Class

Public NotInheritable Class MintResult
    Public Property IssuerIdCom As String = ""
    Public Property RecipientIdCom As String = ""
    Public Property CollectionId As String = ""
    Public Property TokenId As String = ""
    Public Property MintTx As String = ""
    Public Property BlockSlot As ULong
    Public Property ContentCommitment As String = ""
    Public Property Uri As String = ""
    Public Property EnvelopeBytes As Integer
End Class

Friend Module JsonHelpers
    ''' <summary>Reads the first matching string (or number as raw text) property.</summary>
    Friend Function JsonString(el As JsonElement, ParamArray names As String()) As String
        If el.ValueKind <> JsonValueKind.Object Then Return ""
        For Each name In names
            Dim prop As JsonElement
            If el.TryGetProperty(name, prop) Then
                If prop.ValueKind = JsonValueKind.String Then Return If(prop.GetString(), "")
                If prop.ValueKind = JsonValueKind.Number Then Return prop.GetRawText()
            End If
        Next
        Return ""
    End Function
End Module
