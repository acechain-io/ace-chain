Imports System
Imports System.Collections.Generic
Imports System.Globalization
Imports System.IO
Imports System.Net.Http
Imports System.Numerics
Imports System.Security.Cryptography
Imports System.Text
Imports System.Text.Encodings.Web
Imports System.Text.Json
Imports System.Threading.Tasks

''' <summary>
''' Local VB.NET flow: derive id_com/public key and encrypt/sign through the acegf
''' native library, then submit the locally built NFT payloads to ACE JSON-RPC.
''' Mirrors shared/contract.ts and local/typescript/minter.ts.
''' </summary>
Public NotInheritable Class AceLocalInvoiceMinter
    Private Const InvoiceCollectionPrefix As String = "ace-invoice-v1:"
    Private Const CollectionFlags As UShort = 6US
    Private Const ItemFlagSoulbound As Byte = 1
    Private Const CommitmentBindsPlaintext As Byte = 0
    Private Const NftKind As String = "file"
    Private Const GraphProgramLastByte As Byte = 4
    Private Const OpCreateDocument As Byte = &H10
    Private Const GraphVersion As Byte = 1
    Private Const MaxSafeInteger As Long = 9007199254740991L
    Private Const InvoiceSchemaIdHex As String = "aeb086db9ed11fa136b8cbfb8418fe3f2224b86f4db9cf2747f08d75a45504de"
    Private Const InvoiceSchemaHashHex As String = "d5cf98c3d37d7b86df247c77fed05fe81edfc276fc07f25c7a3b6f3b786f3741"

    Private Shared ReadOnly Utf8 As New UTF8Encoding(False)

    Private ReadOnly _rpcUrl As String
    Private ReadOnly _chainId As UInteger
    Private ReadOnly _mnemonic As String
    Private ReadOnly _passphrase As String
    Private ReadOnly _idCom As String
    Private ReadOnly _mlDsaPubKeyHex As String
    Private ReadOnly _http As HttpClient

    Private Sub New(
        rpcUrl As String,
        chainId As UInteger,
        mnemonic As String,
        passphrase As String,
        idCom As String,
        mlDsaPubKeyHex As String
    )
        _rpcUrl = rpcUrl
        _chainId = chainId
        _mnemonic = mnemonic
        _passphrase = passphrase
        _idCom = idCom
        _mlDsaPubKeyHex = mlDsaPubKeyHex
        _http = New HttpClient With {.Timeout = TimeSpan.FromSeconds(20)}
    End Sub

    Public Shared Function OpenAsync(
        rpcUrl As String,
        chainId As UInteger,
        mnemonic As String,
        passphrase As String
    ) As Task(Of AceLocalInvoiceMinter)
        Dim idCom = AceGfNative.NativeIdentityId(mnemonic, passphrase, chainId)
        Dim pubKey = AceGfNative.MlDsa44PubKeyHex(mnemonic, passphrase)
        If idCom.Length <> 64 Then Throw New InvalidOperationException("ACE-GF returned an unexpected id_com")
        If pubKey.Length <> 1312 * 2 Then Throw New InvalidOperationException("ACE-GF returned an unexpected ML-DSA-44 public key")
        Return Task.FromResult(New AceLocalInvoiceMinter(rpcUrl, chainId, mnemonic, passphrase, idCom, pubKey))
    End Function

    Public Async Function MintInvoiceAsync(
        invoice As InvoiceInput,
        recipient As RecipientKeys,
        Optional registerGraphDocument As Boolean = True
    ) As Task(Of MintResult)
        If recipient Is Nothing Then Throw New ArgumentNullException(NameOf(recipient))
        Dim normalized = NormalizeInvoice(invoice)
        Dim recipientId = NormalizeHex32(recipient.IdCom, "recipient.idCom")
        Dim x25519 = If(recipient.X25519B64, "").Trim()
        Dim xkem = If(recipient.XkemB64, "").Trim()
        RecipientKeys.ValidateBase64(x25519, "recipient.x25519", 4096)
        RecipientKeys.ValidateBase64(xkem, "recipient.xkem", 8192)

        Dim plaintext = BuildInvoicePlaintext(normalized, _idCom, recipientId)
        Dim envelopeJson = AceGfNative.EncryptForRecipientV2(_mnemonic, _passphrase, x25519, xkem, plaintext)
        Dim envelope = Utf8.GetBytes(envelopeJson)
        If envelope.Length = 0 Then Throw New InvalidOperationException("encryption returned an empty envelope")

        Dim commitment = Sha256Hex(plaintext)
        Dim uri = "ace://invoice/" & commitment
        Dim seed = Sha256Hex(Concat(Utf8.GetBytes(InvoiceCollectionPrefix), HexToBytes(_idCom)))
        Dim collectionId = Sha256Hex(Concat(Utf8.GetBytes("ace-nft-collection-v1:"), HexToBytes(_idCom), HexToBytes(seed)))

        Dim existing As JsonElement?
        Try
            existing = Await GetCollectionAsync(collectionId)
        Catch
            existing = Nothing
        End Try
        If Not existing.HasValue Then
            Dim createPayload = NftCreateCollectionPayload(
                collectionId, seed, CollectionFlags, "ACE Invoices", "INV", "ace://invoice/"
            )
            Await SendPayloadAsync(createPayload)
        End If
        Dim beforeNext = Await CollectionNextTokenIdAsync(collectionId)

        Dim mintPayload = NftMintUniqueEncryptedPayload(
            collectionId,
            recipientId,
            ItemFlagSoulbound,
            uri,
            commitment,
            CommitmentBindsPlaintext,
            NftKind,
            envelope
        )
        Dim mintReceipt = Await SendPayloadAsync(mintPayload)
        Dim tokenId = Await ResolveTokenIdAsync(collectionId, beforeNext, recipientId, commitment, uri)

        Dim result As New MintResult With {
            .IssuerIdCom = _idCom,
            .RecipientIdCom = recipientId,
            .CollectionId = collectionId,
            .TokenId = If(tokenId, ""),
            .MintTx = mintReceipt.Hash,
            .BlockSlot = mintReceipt.BlockSlot,
            .ContentCommitment = commitment,
            .Uri = uri,
            .EnvelopeBytes = envelope.Length
        }

        If registerGraphDocument Then
            Dim graphDocumentId = InvoiceDocumentIdHex(normalized, _idCom)
            Try
                Dim graphPayload = BuildInvoiceGraphDocumentPayload(normalized, _idCom, recipientId, commitment, uri)
                Dim graphReceipt = Await SendPayloadAsync(graphPayload)
                result.GraphDocumentId = graphDocumentId
                result.GraphTx = graphReceipt.Hash
                result.GraphBlockSlot = graphReceipt.BlockSlot
            Catch ex As Exception
                Throw New InvalidOperationException(
                    "invoice NFT minted (tx " & mintReceipt.Hash & ") but graph document failed: " & ex.Message,
                    ex
                )
            End Try
        End If
        Return result
    End Function

    Private Shared Function NormalizeInvoice(invoice As InvoiceInput) As NormalizedInvoice
        If invoice Is Nothing Then Throw New ArgumentNullException(NameOf(invoice))
        Dim docNumber = RequireText(invoice.DocNumber, "invoice.docNumber", 128)
        Dim legalId = OptionalText(invoice.LegalId, "invoice.legalId", 128)
        If legalId = "" Then legalId = docNumber
        Dim currency = NormalizeCurrency(invoice.Currency)
        Dim faceAmount = NormalizeAmount(invoice.FaceAmount, "invoice.faceAmount")
        If BigInteger.Parse(faceAmount, CultureInfo.InvariantCulture) <= BigInteger.Zero Then
            Throw New ArgumentException("invoice.faceAmount must be greater than zero")
        End If
        Dim financingBase = TrimRust(invoice.FinancingBase)
        If financingBase = "" Then financingBase = faceAmount Else financingBase = NormalizeAmount(financingBase, "invoice.financingBase")
        If BigInteger.Parse(financingBase, CultureInfo.InvariantCulture) > BigInteger.Parse(faceAmount, CultureInfo.InvariantCulture) Then
            Throw New ArgumentException("invoice.financingBase cannot exceed invoice.faceAmount")
        End If

        Dim issuedAt As Long
        If invoice.IssuedAt.HasValue Then
            issuedAt = ValidateTimestamp(invoice.IssuedAt.Value, "invoice.issuedAt")
        Else
            issuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        End If
        Dim dueAt As Long
        If invoice.DueAt.HasValue Then
            dueAt = ValidateTimestamp(invoice.DueAt.Value, "invoice.dueAt")
        Else
            dueAt = issuedAt + 30L * 86400L
            If dueAt > MaxSafeInteger Then Throw New ArgumentException("invoice.dueAt exceeds the safe integer range")
        End If
        If dueAt <> 0L AndAlso dueAt < issuedAt Then Throw New ArgumentException("invoice.dueAt cannot precede invoice.issuedAt")

        Dim lineItems As List(Of NormalizedLineItem) = Nothing
        If invoice.LineItems IsNot Nothing Then
            If invoice.LineItems.Count > 1000 Then Throw New ArgumentException("invoice.lineItems has more than 1000 entries")
            lineItems = New List(Of NormalizedLineItem)()
            For index As Integer = 0 To invoice.LineItems.Count - 1
                Dim raw = invoice.LineItems(index)
                Dim prefix = "invoice.lineItems[" & index.ToString(CultureInfo.InvariantCulture) & "]"
                If raw Is Nothing Then Throw New ArgumentException(prefix & " must be an object")
                lineItems.Add(New NormalizedLineItem With {
                    .Description = RequireText(raw.Description, prefix & ".description", 512),
                    .Quantity = OptionalText(raw.Quantity, prefix & ".quantity", 64),
                    .UnitPrice = OptionalText(raw.UnitPrice, prefix & ".unitPrice", 64),
                    .Amount = OptionalText(raw.Amount, prefix & ".amount", 64)
                })
            Next
        End If

        Dim source As NormalizedInvoiceSource = Nothing
        If invoice.Source IsNot Nothing Then
            Dim rawSource = invoice.Source
            source = New NormalizedInvoiceSource With {
                .Application = RequireText(rawSource.Application, "invoice.source.application", 64),
                .Workbook = OptionalText(rawSource.Workbook, "invoice.source.workbook", 256),
                .Sheet = OptionalText(rawSource.Sheet, "invoice.source.sheet", 128),
                .File = OptionalText(rawSource.File, "invoice.source.file", 256)
            }
            If rawSource.Row.HasValue Then
                Dim row = rawSource.Row.Value
                If row < 0L OrElse row > MaxSafeInteger Then
                    Throw New ArgumentException("invoice.source.row must be a non-negative integer")
                End If
                source.Row = row
            End If
        End If

        Return New NormalizedInvoice With {
            .DocNumber = docNumber,
            .LegalId = legalId,
            .Currency = currency,
            .FaceAmount = faceAmount,
            .FinancingBase = financingBase,
            .IssuedAt = issuedAt,
            .DueAt = dueAt,
            .SellerName = OptionalText(invoice.SellerName, "invoice.sellerName", 256),
            .BuyerName = OptionalText(invoice.BuyerName, "invoice.buyerName", 256),
            .Description = OptionalText(invoice.Description, "invoice.description", 2048),
            .LineItems = lineItems,
            .Source = source
        }
    End Function

    Private Shared Function ValidateTimestamp(value As Long, field As String) As Long
        If value < 0L OrElse value > MaxSafeInteger Then
            Throw New ArgumentException(field & " must be a non-negative integer Unix timestamp in seconds")
        End If
        Return value
    End Function

    Private Shared Function IsRustWhitespace(ch As Char) As Boolean
        Select Case AscW(ch)
            Case &H9, &HA, &HB, &HC, &HD, &H20, &H85, &HA0, &H1680, &H2000 To &H200A, &H2028, &H2029, &H202F, &H205F, &H3000
                Return True
        End Select
        Return False
    End Function

    ''' <summary>Trims the Unicode White_Space set used by Rust's str::trim.</summary>
    Private Shared Function TrimRust(value As String) As String
        If value Is Nothing Then Return ""
        Dim start = 0
        Dim last = value.Length - 1
        While start <= last AndAlso IsRustWhitespace(value(start))
            start += 1
        End While
        While last >= start AndAlso IsRustWhitespace(value(last))
            last -= 1
        End While
        If last < start Then Return ""
        Return value.Substring(start, last - start + 1)
    End Function

    Private Shared Function RequireText(value As String, field As String, maxLength As Integer) As String
        Dim trimmed = TrimRust(value)
        If trimmed = "" Then Throw New ArgumentException(field & " is required")
        If trimmed.Length > maxLength Then Throw New ArgumentException(field & " is longer than " & maxLength & " characters")
        Return trimmed
    End Function

    Private Shared Function OptionalText(value As String, field As String, maxLength As Integer) As String
        Dim trimmed = TrimRust(value)
        If trimmed.Length > maxLength Then Throw New ArgumentException(field & " is longer than " & maxLength & " characters")
        Return trimmed
    End Function

    Private Shared Function NormalizeCurrency(value As String) As String
        Dim trimmed = TrimRust(value)
        Dim sb As New StringBuilder(trimmed.Length)
        For Each ch In trimmed
            If ch >= "a"c AndAlso ch <= "z"c Then
                sb.Append(ChrW(AscW(ch) - 32))
            Else
                sb.Append(ch)
            End If
        Next
        Dim currency = sb.ToString()
        If currency.Length < 3 OrElse currency.Length > 8 Then
            Throw New ArgumentException("invoice.currency must be 3-8 uppercase ASCII letters or digits")
        End If
        For Each ch In currency
            Dim valid = (ch >= "A"c AndAlso ch <= "Z"c) OrElse (ch >= "0"c AndAlso ch <= "9"c)
            If Not valid Then Throw New ArgumentException("invoice.currency must be 3-8 uppercase ASCII letters or digits")
        Next
        Return currency
    End Function

    Private Shared Function NormalizeAmount(value As String, field As String) As String
        Dim trimmed = TrimRust(value)
        If trimmed = "" Then Throw New ArgumentException(field & " must be an unsigned decimal integer string")
        For Each ch In trimmed
            If ch < "0"c OrElse ch > "9"c Then Throw New ArgumentException(field & " must be an unsigned decimal integer string")
        Next
        Dim parsed = BigInteger.Parse(trimmed, CultureInfo.InvariantCulture)
        Dim maxU128 = (BigInteger.One << 128) - BigInteger.One
        If parsed > maxU128 Then Throw New ArgumentException(field & " exceeds u128")
        Return parsed.ToString(CultureInfo.InvariantCulture)
    End Function

    Private Shared Function BuildInvoicePlaintext(invoice As NormalizedInvoice, sellerIdCom As String, buyerIdCom As String) As Byte()
        Using ms As New MemoryStream()
            Dim options As New JsonWriterOptions With {
                .Indented = False,
                .Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            }
            Using writer As New Utf8JsonWriter(ms, options)
                writer.WriteStartObject()
                writer.WriteString("schema", "ace.invoice.v1")
                writer.WriteString("documentType", "invoice")
                writer.WriteString("docNumber", invoice.DocNumber)
                writer.WriteString("legalId", invoice.LegalId)
                writer.WriteString("currency", invoice.Currency)
                writer.WriteString("faceAmount", invoice.FaceAmount)
                writer.WriteString("financingBase", invoice.FinancingBase)
                writer.WriteNumber("issuedAt", invoice.IssuedAt)
                writer.WriteNumber("dueAt", invoice.DueAt)
                writer.WritePropertyName("seller")
                writer.WriteStartObject()
                writer.WriteString("idCom", sellerIdCom)
                If invoice.SellerName <> "" Then writer.WriteString("name", invoice.SellerName)
                writer.WriteEndObject()
                writer.WritePropertyName("buyer")
                writer.WriteStartObject()
                writer.WriteString("idCom", buyerIdCom)
                If invoice.BuyerName <> "" Then writer.WriteString("name", invoice.BuyerName)
                writer.WriteEndObject()
                If invoice.Description <> "" Then writer.WriteString("description", invoice.Description)
                If invoice.LineItems IsNot Nothing Then
                    writer.WritePropertyName("lineItems")
                    writer.WriteStartArray()
                    For Each item In invoice.LineItems
                        writer.WriteStartObject()
                        writer.WriteString("description", item.Description)
                        If item.Quantity <> "" Then writer.WriteString("quantity", item.Quantity)
                        If item.UnitPrice <> "" Then writer.WriteString("unitPrice", item.UnitPrice)
                        If item.Amount <> "" Then writer.WriteString("amount", item.Amount)
                        writer.WriteEndObject()
                    Next
                    writer.WriteEndArray()
                End If
                If invoice.Source IsNot Nothing Then
                    writer.WritePropertyName("source")
                    writer.WriteStartObject()
                    writer.WriteString("application", invoice.Source.Application)
                    If invoice.Source.Workbook <> "" Then writer.WriteString("workbook", invoice.Source.Workbook)
                    If invoice.Source.Sheet <> "" Then writer.WriteString("sheet", invoice.Source.Sheet)
                    If invoice.Source.File <> "" Then writer.WriteString("file", invoice.Source.File)
                    If invoice.Source.Row.HasValue Then writer.WriteNumber("row", invoice.Source.Row.Value)
                    writer.WriteEndObject()
                End If
                writer.WriteEndObject()
            End Using
            Return ms.ToArray()
        End Using
    End Function

    Private Shared Function Sha256(data As Byte()) As Byte()
        Return SHA256.HashData(data)
    End Function

    Friend Shared Function Sha256Hex(data As Byte()) As String
        Return BytesToHex(SHA256.HashData(data))
    End Function

    Friend Shared Function BytesToHex(data As Byte()) As String
        Return Convert.ToHexString(data).ToLowerInvariant()
    End Function

    Friend Shared Function HexToBytes(hex As String) As Byte()
        Dim clean = If(hex, "").Trim()
        If clean.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then clean = clean.Substring(2)
        If clean.Length Mod 2 <> 0 Then Throw New ArgumentException("hex string has odd length")
        Return Convert.FromHexString(clean)
    End Function

    Private Shared Function NormalizeHex32(value As String, field As String) As String
        Dim clean = If(value, "").Trim().ToLowerInvariant()
        If clean.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then clean = clean.Substring(2)
        If clean.Length <> 64 Then Throw New ArgumentException(field & " must be 32 bytes of hex")
        For Each ch In clean
            Dim valid = (ch >= "0"c AndAlso ch <= "9"c) OrElse (ch >= "a"c AndAlso ch <= "f"c)
            If Not valid Then Throw New ArgumentException(field & " must be 32 bytes of hex")
        Next
        Return clean
    End Function

    Private Shared Function Concat(ParamArray parts As Byte()()) As Byte()
        Using ms As New MemoryStream()
            For Each part In parts
                If part IsNot Nothing AndAlso part.Length > 0 Then ms.Write(part, 0, part.Length)
            Next
            Return ms.ToArray()
        End Using
    End Function

    Private Shared Function U16LE(value As Integer) As Byte()
        If value < 0 OrElse value > &HFFFF Then Throw New ArgumentOutOfRangeException(NameOf(value))
        Return New Byte() {CByte(value And &HFF), CByte((value >> 8) And &HFF)}
    End Function

    Private Shared Function U32LE(value As Long) As Byte()
        If value < 0L OrElse value > &HFFFFFFFFL Then Throw New ArgumentOutOfRangeException(NameOf(value))
        Return New Byte() {
            CByte(value And &HFFL),
            CByte((value >> 8) And &HFFL),
            CByte((value >> 16) And &HFFL),
            CByte((value >> 24) And &HFFL)
        }
    End Function

    Private Shared Function U64LE(value As ULong) As Byte()
        Dim result(7) As Byte
        Dim remaining = value
        For i As Integer = 0 To 7
            result(i) = CByte(remaining And &HFFUL)
            remaining >>= 8
        Next
        Return result
    End Function

    Private Shared Function U128LE(decimalString As String) As Byte()
        Dim parsed = BigInteger.Parse(decimalString, CultureInfo.InvariantCulture)
        If parsed < BigInteger.Zero Then Throw New ArgumentException("u128 cannot be negative")
        Dim bytes = parsed.ToByteArray()
        Dim result(15) As Byte
        Dim copyLength = Math.Min(bytes.Length, 16)
        Array.Copy(bytes, 0, result, 0, copyLength)
        For i As Integer = 16 To bytes.Length - 1
            If bytes(i) <> 0 Then Throw New ArgumentException("u128 overflow")
        Next
        Return result
    End Function

    Private Shared Function PackCurrency(currency As String) As Byte()
        Dim bytes = Utf8.GetBytes(currency)
        If bytes.Length > 8 Then Throw New ArgumentException("currency exceeds 8 bytes")
        Dim result(7) As Byte
        Array.Copy(bytes, 0, result, 0, bytes.Length)
        Return result
    End Function

    Private Shared Function Str16(value As String) As Byte()
        Dim bytes = Utf8.GetBytes(value)
        If bytes.Length > &HFFFF Then Throw New ArgumentException("string exceeds 65535 bytes")
        Return Concat(U16LE(bytes.Length), bytes)
    End Function

    Private Shared Function HashParts(domain As String, ParamArray parts As Byte()()) As Byte()
        Using ms As New MemoryStream()
            Dim domainBytes = Utf8.GetBytes(domain)
            ms.Write(domainBytes, 0, domainBytes.Length)
            For Each part In parts
                Dim length = U64LE(CULng(part.Length))
                ms.Write(length, 0, length.Length)
                If part.Length > 0 Then ms.Write(part, 0, part.Length)
            Next
            Return SHA256.HashData(ms.ToArray())
        End Using
    End Function

    Private Shared Function InvoiceDocumentIdHex(invoice As NormalizedInvoice, issuerIdComHex As String) As String
        Return BytesToHex(HashParts(
            "ace-graph-document:v1:",
            HexToBytes(issuerIdComHex),
            Utf8.GetBytes(invoice.LegalId),
            Utf8.GetBytes(invoice.DocNumber),
            U64LE(CULng(invoice.IssuedAt)),
            Utf8.GetBytes(invoice.Currency)
        ))
    End Function

    Private Shared Function WriteUInt32LE(buffer As Byte(), offset As Integer, value As UInteger)
        buffer(offset) = CByte(value And &HFFUI)
        buffer(offset + 1) = CByte((value >> 8) And &HFFUI)
        buffer(offset + 2) = CByte((value >> 16) And &HFFUI)
        buffer(offset + 3) = CByte((value >> 24) And &HFFUI)
    End Sub

    Private Shared Function NftInvokePayload(accounts As IReadOnlyList(Of Byte()), data As Byte()) As Byte()
        Dim programId(31) As Byte
        programId(31) = CByte(3)
        Using ms As New MemoryStream()
            ms.WriteByte(CByte(&H20))
            ms.Write(programId, 0, programId.Length)
            ms.WriteByte(CByte(accounts.Count))
            For Each account In accounts
                If account.Length <> 32 Then Throw New ArgumentException("NFT account must be 32 bytes")
                ms.Write(account, 0, account.Length)
            Next
            If data.Length > 0 Then ms.Write(data, 0, data.Length)
            Return ms.ToArray()
        End Using
    End Function

    Private Shared Function GraphInvokePayload(data As Byte()) As Byte()
        Dim programId(31) As Byte
        programId(31) = GraphProgramLastByte
        Using ms As New MemoryStream()
            ms.WriteByte(CByte(&H20))
            ms.Write(programId, 0, programId.Length)
            ms.WriteByte(0)
            If data.Length > 0 Then ms.Write(data, 0, data.Length)
            Return ms.ToArray()
        End Using
    End Function

    Private Shared Function NftCreateCollectionPayload(
        collectionIdHex As String,
        seedHex As String,
        flags As UShort,
        name As String,
        symbol As String,
        baseUri As String
    ) As Byte()
        Dim nameBytes = Utf8.GetBytes(name)
        Dim symbolBytes = Utf8.GetBytes(symbol)
        Dim uriBytes = Utf8.GetBytes(baseUri)
        Dim data = Concat(
            New Byte() {CByte(&H0), CByte(&H0)},
            U16LE(CInt(flags)),
            U16LE(nameBytes.Length),
            U16LE(symbolBytes.Length),
            U16LE(uriBytes.Length),
            nameBytes,
            symbolBytes,
            uriBytes
        )
        Return NftInvokePayload(
            New List(Of Byte()) From {HexToBytes(collectionIdHex), HexToBytes(seedHex)},
            data
        )
    End Function

    Private Shared Function NftMintUniqueEncryptedPayload(
        collectionIdHex As String,
        recipientIdComHex As String,
        itemFlags As Byte,
        uri As String,
        contentCommitmentHex As String,
        commitmentBinds As Byte,
        kind As String,
        envelope As Byte()
    ) As Byte()
        Dim uriBytes = Utf8.GetBytes(uri)
        Dim kindBytes = Utf8.GetBytes(kind)
        If kindBytes.Length > 255 Then Throw New ArgumentException("kind is too long")
        Dim data = Concat(
            New Byte() {CByte(&H11), itemFlags, commitmentBinds},
            U16LE(uriBytes.Length),
            uriBytes,
            HexToBytes(contentCommitmentHex),
            New Byte() {CByte(kindBytes.Length)},
            kindBytes,
            U32LE(CLng(envelope.Length)),
            envelope
        )
        Return NftInvokePayload(
            New List(Of Byte()) From {HexToBytes(collectionIdHex), HexToBytes(recipientIdComHex)},
            data
        )
    End Function

    Private Shared Function BuildInvoiceGraphDocumentPayload(
        invoice As NormalizedInvoice,
        issuerIdComHex As String,
        subjectIdComHex As String,
        contentCommitmentHex As String,
        uri As String
    ) As Byte()
        Dim docId = HexToBytes(InvoiceDocumentIdHex(invoice, issuerIdComHex))
        Dim data = Concat(
            New Byte() {OpCreateDocument, GraphVersion},
            docId,
            HexToBytes(InvoiceSchemaIdHex),
            U32LE(1L),
            HexToBytes(InvoiceSchemaHashHex),
            HexToBytes(subjectIdComHex),
            U128LE(invoice.FaceAmount),
            U128LE(invoice.FinancingBase),
            U64LE(CULng(invoice.IssuedAt)),
            U64LE(CULng(invoice.DueAt)),
            HexToBytes(contentCommitmentHex),
            PackCurrency(invoice.Currency),
            Str16("invoice"),
            Str16(invoice.LegalId),
            Str16(invoice.DocNumber),
            Str16(uri)
        )
        Return GraphInvokePayload(data)
    End Function

    Private Async Function RpcAsync(method As String, rpcParams As Object()) As Task(Of JsonElement)
        Dim body = JsonSerializer.Serialize(New Dictionary(Of String, Object) From {
            {"jsonrpc", "2.0"},
            {"id", 1},
            {"method", method},
            {"params", rpcParams}
        })
        Using content As New StringContent(body, Utf8, "application/json")
            Using response As HttpResponseMessage = Await _http.PostAsync(_rpcUrl, content)
                Dim text = Await response.Content.ReadAsStringAsync()
                If Not response.IsSuccessStatusCode Then
                    Throw New HttpRequestException(method & ": HTTP " & CInt(response.StatusCode) & " " & text)
                End If
                Using doc = JsonDocument.Parse(text)
                    Dim root = doc.RootElement
                    Dim errorElement As JsonElement
                    If root.TryGetProperty("error", errorElement) AndAlso errorElement.ValueKind <> JsonValueKind.Null Then
                        Dim message = JsonString(errorElement, "message")
                        If message = "" Then message = errorElement.GetRawText()
                        Throw New InvalidOperationException(method & ": " & message)
                    End If
                    Dim resultElement As JsonElement
                    If Not root.TryGetProperty("result", resultElement) Then
                        Throw New InvalidOperationException(method & ": missing result")
                    End If
                    Return resultElement.Clone()
                End Using
            End Using
        End Using
    End Function

    Private Async Function SendPayloadAsync(payload As Byte()) As Task(Of ReceiptInfo)
        Dim status = Await RpcAsync("ace_getNetworkStatus", Array.Empty(Of Object)())
        Dim slotElement As JsonElement
        If status.ValueKind <> JsonValueKind.Object OrElse Not status.TryGetProperty("current_slot", slotElement) Then
            Throw New InvalidOperationException("ace_getNetworkStatus returned no current_slot")
        End If
        Dim slotValue = slotElement.GetUInt64()
        If slotValue > UInteger.MaxValue Then Throw New InvalidOperationException("current_slot exceeds u32")
        Dim slot = CUInt(slotValue)

        Dim idBytes = HexToBytes(_idCom)
        Dim message(88) As Byte
        message(0) = CByte(2)
        Dim payloadHash = Sha256(payload)
        Array.Copy(payloadHash, 0, message, 1, 32)
        Array.Copy(idBytes, 0, message, 33, 32)
        WriteUInt32LE(message, 65, _chainId)
        WriteUInt32LE(message, 69, slot)
        Dim signature = AceGfNative.AttestationSign(_mnemonic, _passphrase, message)
        If signature.Length <> 2420 Then Throw New InvalidOperationException("ML-DSA-44 signature has an unexpected length")

        Dim submitted = Await RpcAsync("ace_submitSignedPayload", New Object() {
            _idCom,
            BytesToHex(payload),
            BytesToHex(signature),
            _mlDsaPubKeyHex,
            _chainId,
            slot,
            Nothing
        })
        If submitted.ValueKind <> JsonValueKind.String Then Throw New InvalidOperationException("ace_submitSignedPayload returned no hash")
        Dim txHash = If(submitted.GetString(), "")
        If txHash = "" Then Throw New InvalidOperationException("ace_submitSignedPayload returned an empty hash")
        Return Await WaitReceiptAsync(txHash)
    End Function

    Private Async Function WaitReceiptAsync(txHash As String) As Task(Of ReceiptInfo)
        Dim deadline = DateTime.UtcNow.AddSeconds(120)
        While DateTime.UtcNow < deadline
            Dim receipt As JsonElement = Nothing
            Dim rpcFailed = False
            Try
                receipt = Await RpcAsync("ace_getTransactionReceipt", New Object() {txHash})
            Catch
                rpcFailed = True
            End Try
            If rpcFailed Then
                Await Task.Delay(400)
                Continue While
            End If
            If receipt.ValueKind = JsonValueKind.Object Then
                Dim statusElement As JsonElement
                Dim succeeded = receipt.TryGetProperty("status", statusElement) AndAlso statusElement.ValueKind = JsonValueKind.True
                If Not succeeded Then
                    Dim err = JsonString(receipt, "error")
                    If err = "" Then err = "transaction reverted"
                    Throw New InvalidOperationException("transaction " & txHash & " failed: " & err)
                End If
                Dim blockSlot As ULong = 0
                Dim slotElement As JsonElement
                If receipt.TryGetProperty("block_slot", slotElement) AndAlso slotElement.ValueKind = JsonValueKind.Number Then
                    Dim parsed As ULong
                    If slotElement.TryGetUInt64(parsed) Then blockSlot = parsed
                End If
                Return New ReceiptInfo With {.Hash = txHash, .BlockSlot = blockSlot}
            End If
            Await Task.Delay(400)
        End While
        Throw New TimeoutException("timed out waiting for transaction " & txHash)
    End Function

    Private Async Function GetCollectionAsync(collectionId As String) As Task(Of JsonElement?)
        Dim result = Await RpcAsync("ace_getNftCollection", New Object() {collectionId})
        If result.ValueKind = JsonValueKind.Null Then Return Nothing
        Return result
    End Function

    Private Async Function CollectionNextTokenIdAsync(collectionId As String) As Task(Of BigInteger)
        Try
            Dim collection = Await GetCollectionAsync(collectionId)
            If Not collection.HasValue Then Return BigInteger.Zero
            Dim raw = JsonString(collection.Value, "next_token_id")
            If raw = "" Then Return BigInteger.Zero
            Return BigInteger.Parse(raw, CultureInfo.InvariantCulture)
        Catch
            Return BigInteger.Zero
        End Try
    End Function

    Private Async Function ResolveTokenIdAsync(
        collectionId As String,
        beforeNext As BigInteger,
        ownerIdCom As String,
        contentCommitment As String,
        uri As String
    ) As Task(Of String)
        Dim afterNext = Await CollectionNextTokenIdAsync(collectionId)
        If afterNext <= beforeNext Then Return Nothing
        Dim windowFloor = If(afterNext > 64, afterNext - 64, BigInteger.Zero)
        Dim floor = BigInteger.Max(beforeNext, windowFloor)
        Dim id = afterNext - BigInteger.One
        While id >= floor
            Try
                Dim item = Await RpcAsync("ace_getNft", New Object() {collectionId, id.ToString(CultureInfo.InvariantCulture)})
                If item.ValueKind = JsonValueKind.Object Then
                    Dim owner = JsonString(item, "owner_idcom").Trim()
                    If owner.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then owner = owner.Substring(2)
                    Dim commitment = JsonString(item, "content_commitment").Trim()
                    If commitment.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then commitment = commitment.Substring(2)
                    Dim itemUri = JsonString(item, "uri")
                    If String.Equals(owner, ownerIdCom, StringComparison.OrdinalIgnoreCase) AndAlso String.Equals(commitment, contentCommitment, StringComparison.OrdinalIgnoreCase) AndAlso String.Equals(itemUri, uri, StringComparison.Ordinal) Then
                        Return id.ToString(CultureInfo.InvariantCulture)
                    End If
                End If
            Catch
                ' try the next id in the counter window
            End Try
            If id = BigInteger.Zero Then Exit While
            id -= BigInteger.One
        End While
        Return Nothing
    End Function

    Private Structure ReceiptInfo
        Public Hash As String
        Public BlockSlot As ULong
    End Structure
End Class
