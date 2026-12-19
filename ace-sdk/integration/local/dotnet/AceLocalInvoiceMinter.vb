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
Imports System.Text.RegularExpressions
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

    Public Async Function MintInvoiceAsync(invoice As InvoiceInput, recipient As RecipientKeys) As Task(Of MintResult)
        If recipient Is Nothing Then Throw New ArgumentNullException(NameOf(recipient))
        Dim normalized = NormalizeInvoice(invoice)
        Dim recipientId = NormalizeHex32(recipient.IdCom, "recipient.idCom")
        Dim x25519 = If(recipient.X25519B64, "").Trim()
        Dim xkem = If(recipient.XkemB64, "").Trim()
        If x25519 = "" OrElse xkem = "" Then Throw New ArgumentException("recipient needs x25519 and xkem Base64 keys")

        Dim plaintext = BuildInvoicePlaintext(normalized, _idCom, recipientId)
        Dim envelopeJson = AceGfNative.EncryptForRecipientV2(_mnemonic, _passphrase, x25519, xkem, plaintext)
        Dim envelope = Utf8.GetBytes(envelopeJson)
        If envelope.Length = 0 Then Throw New InvalidOperationException("encryption returned an empty envelope")

        Dim commitment = Sha256Hex(plaintext)
        Dim uri = "ace://invoice/" & commitment
        Dim seed = Sha256Hex(Concat(Utf8.GetBytes(InvoiceCollectionPrefix), HexToBytes(_idCom)))
        Dim collectionId = Sha256Hex(Concat(Utf8.GetBytes("ace-nft-collection-v1:"), HexToBytes(_idCom), HexToBytes(seed)))

        Dim existing = Await GetCollectionAsync(collectionId)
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

        Return New MintResult With {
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
    End Function

    Private Shared Function NormalizeInvoice(invoice As InvoiceInput) As InvoiceInput
        If invoice Is Nothing Then Throw New ArgumentNullException(NameOf(invoice))
        Dim docNumber = RequireText(invoice.DocNumber, "invoice.docNumber", 128)
        Dim legalId = If(String.IsNullOrWhiteSpace(invoice.LegalId), docNumber, invoice.LegalId.Trim())
        If legalId.Length > 128 Then Throw New ArgumentException("invoice.legalId is longer than 128 characters")
        Dim currency = If(invoice.Currency, "").Trim().ToUpperInvariant()
        If Not Regex.IsMatch(currency, "^[A-Z0-9]{3,8}$") Then
            Throw New ArgumentException("invoice.currency must be 3-8 uppercase ASCII letters or digits")
        End If
        Dim faceAmount = NormalizeAmount(invoice.FaceAmount, "invoice.faceAmount")
        If BigInteger.Parse(faceAmount, CultureInfo.InvariantCulture) <= BigInteger.Zero Then
            Throw New ArgumentException("invoice.faceAmount must be greater than zero")
        End If
        Dim financingBase = If(
            String.IsNullOrWhiteSpace(invoice.FinancingBase),
            faceAmount,
            NormalizeAmount(invoice.FinancingBase, "invoice.financingBase")
        )
        If BigInteger.Parse(financingBase, CultureInfo.InvariantCulture) > BigInteger.Parse(faceAmount, CultureInfo.InvariantCulture) Then
            Throw New ArgumentException("invoice.financingBase cannot exceed invoice.faceAmount")
        End If
        Dim issuedAt = If(invoice.IssuedAt > 0L, invoice.IssuedAt, DateTimeOffset.UtcNow.ToUnixTimeSeconds())
        Dim dueAt = If(invoice.DueAt > 0L, invoice.DueAt, issuedAt + 30L * 86400L)
        If dueAt <> 0L AndAlso dueAt < issuedAt Then Throw New ArgumentException("invoice.dueAt cannot precede invoice.issuedAt")

        Return New InvoiceInput With {
            .DocNumber = docNumber,
            .LegalId = legalId,
            .Currency = currency,
            .FaceAmount = faceAmount,
            .FinancingBase = financingBase,
            .IssuedAt = issuedAt,
            .DueAt = dueAt,
            .SellerName = OptionalText(invoice.SellerName, "invoice.sellerName", 256),
            .BuyerName = OptionalText(invoice.BuyerName, "invoice.buyerName", 256),
            .Description = OptionalText(invoice.Description, "invoice.description", 2048)
        }
    End Function

    Private Shared Function RequireText(value As String, field As String, maxLength As Integer) As String
        Dim trimmed = If(value, "").Trim()
        If trimmed = "" Then Throw New ArgumentException(field & " is required")
        If trimmed.Length > maxLength Then Throw New ArgumentException(field & " is longer than " & maxLength & " characters")
        Return trimmed
    End Function

    Private Shared Function OptionalText(value As String, field As String, maxLength As Integer) As String
        Dim trimmed = If(value, "").Trim()
        If trimmed.Length > maxLength Then Throw New ArgumentException(field & " is longer than " & maxLength & " characters")
        Return trimmed
    End Function

    Private Shared Function NormalizeAmount(value As String, field As String) As String
        Dim trimmed = If(value, "").Trim()
        If Not Regex.IsMatch(trimmed, "^[0-9]+$") Then Throw New ArgumentException(field & " must be an unsigned decimal integer string")
        Dim parsed = BigInteger.Parse(trimmed, CultureInfo.InvariantCulture)
        Dim maxU128 = (BigInteger.One << 128) - BigInteger.One
        If parsed > maxU128 Then Throw New ArgumentException(field & " exceeds u128")
        Return parsed.ToString(CultureInfo.InvariantCulture)
    End Function

    Private Shared Function BuildInvoicePlaintext(invoice As InvoiceInput, sellerIdCom As String, buyerIdCom As String) As Byte()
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
        If Not Regex.IsMatch(clean, "^[0-9a-f]{64}$") Then Throw New ArgumentException(field & " must be 32 bytes of hex")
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

    Private Shared Sub WriteUInt32LE(buffer As Byte(), offset As Integer, value As UInteger)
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
            Dim receipt = Await RpcAsync("ace_getTransactionReceipt", New Object() {txHash})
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
        Dim collection = Await GetCollectionAsync(collectionId)
        If Not collection.HasValue Then Return BigInteger.Zero
        Dim raw = JsonString(collection.Value, "next_token_id")
        If raw = "" Then Return BigInteger.Zero
        Return BigInteger.Parse(raw, CultureInfo.InvariantCulture)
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
