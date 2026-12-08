# API do catálogo do Lux Axia

Em **Configurações da empresa → Catálogo público**, marque **Publicar catálogo para integração**, salve e copie o endereço da API. O catálogo começa privado por empresa e volta a ficar indisponível ao desativar a opção.

## Consultar produtos e combos

```http
GET /api/public/v1/catalog/{empresaId}?limit=50
GET /api/public/v1/catalog/{empresaId}?limit=50&cursor={nextCursor}
GET /api/public/v1/catalog/{empresaId}/items/{itemId}
```

Use o endereço completo copiado nas configurações. As rotas públicas aceitam consultas de outros domínios sem cookie nem token. A listagem retorna até 50 itens por padrão e aceita um limite de 1 a 100. Passe o `nextCursor` ao buscar a próxima página até ele vir como `null`. A consulta de um item retorna o objeto em `item`.

```json
{
  "company": {
    "id": "40acb968-d620-4df3-bc02-093437860bea",
    "name": "Doces da Ana"
  },
  "currency": "BRL",
  "items": [
    {
      "id": "d2a35d9e-2ffb-4409-be66-b0d8afdc3dad",
      "type": "product",
      "name": "Bolo de chocolate",
      "priceCents": 8900,
      "imageUrl": null
    }
  ],
  "nextCursor": null
}
```

`type` é `product` ou `combo`. O preço corresponde ao canal **Loja** na Precificação e vem em centavos. Só entram produtos prontos e combos com preço de loja salvo. `imageUrl` é um endereço público quando o item tem foto. Catálogos privados ou inexistentes, itens indisponíveis e fotos ausentes retornam HTTP 404.

## Usar num app de encomendas

Use o ID do item para guardar a escolha no pedido e consulte o item novamente no servidor do seu app antes de definir o valor a cobrar. A disponibilidade de uma data, a reserva do horário e a confirmação de pagamento são estados do app de encomendas. O catálogo tem acesso somente de leitura.
