# Marcelline Store

Controle privado de vendas fiadas. Cada venda tem nome da cliente, descrição livre do produto, valor total, parcelas e vencimentos ajustáveis. O painel destaca parcelas em atraso ou com vencimento hoje e permite registrar recebimentos.

Cloudflare Workers + D1. O esquema anterior e os dados existentes foram preservados; catálogo e outras funções não são expostos. A autenticação usa os segredos ADMIN_EMAIL e ADMIN_PASSWORD do Worker; nunca armazene credenciais no repositório.
