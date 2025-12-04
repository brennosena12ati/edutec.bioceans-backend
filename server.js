import express from "express"
import cors from "cors"
import mysql from "mysql2"
import 'dotenv/config'
import bcrypt from "bcryptjs"

const { DATABASE_HOST, DATABASE_NAME, DATABASE_USER, DATABASE_PASSWORD } = process.env

const app = express()
const port = 3333

app.use(cors({
    origin: "*"
}))
app.use(express.json())

const database = mysql.createPool({
    database: DATABASE_NAME,
    host: DATABASE_HOST,
    user: DATABASE_USER,
    password: DATABASE_PASSWORD,
    connectionLimit: 10
})

// --- 🔑 ROTAS DE AUTENTICAÇÃO E CRUD ---

app.get("/usuarios", (request, response) => {
    const selecCommand = "SELECT id, name, email, age FROM edutec_biooceans"

    database.query(selecCommand, (error, users) => {
        if (error) {
            console.log(error)
            return response.status(500).json({ message: "Erro ao buscar lista de usuários." })
        }
        response.json(users)
    })
})

app.post("/cadastrar", async (request, response) => {
    const { name, email, age, password } = request.body.user

    // Validação básica (verifique se todos os campos estão presentes)
    if (!name || !email || !age || !password) {
        return response.status(400).json({ message: "Todos os campos são obrigatórios." })
    }

    try {
        // 1. Geração do HASH da senha usando bcrypt
        const salt = await bcrypt.genSalt(10)
        const hashedPassword = await bcrypt.hash(password, salt)

        const insertCommand = `
            INSERT INTO edutec_biooceans(name, email, age, password)  
            VALUES (?, ?, ?, ?)
        `
        // 2. Salva o HASH (senha criptografada) no banco de dados
        database.query(insertCommand, [name, email, age, hashedPassword], (error) => {
            if (error) {
                // Checagem de erro de email duplicado (pode variar dependendo da configuração do MySQL)
                if (error.code === 'ER_DUP_ENTRY') {
                    return response.status(409).json({ message: "Este email já está cadastrado." })
                }
                console.log(error)
                return response.status(500).json({ message: "Erro ao cadastrar usuário." })
            }

            response.status(201).json({ message: "Usuário cadastrado com sucesso!" })
        })

    } catch (error) {
        console.log(error)
        response.status(500).json({ message: "Erro interno do servidor durante o hashing." })
    }
})

// 3. Rota de Login (Autenticação)
app.post("/login", (request, response) => {
    const { email, password } = request.body.user

    const selecCommand = "SELECT * FROM edutec_biooceans WHERE email = ?"

    database.query(selecCommand, [email], async (error, users) => {
        if (error) {
            console.log(error)
            return response.status(500).json({ message: "Erro no servidor ao buscar usuário." })
        }

        const user = users[0]

        // 1. Verifica se o usuário com o email existe
        if (!user) {
            return response.status(401).json({ message: "Email ou senha incorretos" })
        }

        // 2. Compara a senha fornecida com o hash armazenado no BD
        const isMatch = await bcrypt.compare(password, user.password)

        if (!isMatch) {
            return response.status(401).json({ message: "Email ou senha incorretos" })
        }

        // 3. Sucesso: Login realizado
        response.json({ id: user.id, name: user.name, message: "Login realizado com sucesso!" })
    })
})

// 4. Rota de Busca por ID (READ - Individual)
app.get("/usuarios/:id", (request, response) => {
    const userId = request.params.id
    
    const selecCommand = "SELECT id, name, email, age FROM edutec_biooceans WHERE id = ?"

    database.query(selecCommand, [userId], (error, users) => {
        if (error) {
            console.log(error)
            return response.status(500).json({ message: "Erro ao buscar usuário." })
        }

        if (users.length === 0) {
            return response.status(404).json({ message: "Usuário não encontrado." })
        }

        response.json(users[0])
    })
})

// 5. Rota de Atualização (UPDATE)
app.put("/usuarios/:id", async (request, response) => {
    const userId = request.params.id
    const { name, email, age, password } = request.body.user
    const updates = []
    const values = []

    if (name) { updates.push('name = ?'); values.push(name) }
    if (email) { updates.push('email = ?'); values.push(email) }
    if (age) { updates.push('age = ?'); values.push(age) }
    
    if (password) {
        try {
            const salt = await bcrypt.genSalt(10)
            const hashedPassword = await bcrypt.hash(password, salt)
            updates.push('password = ?'); 
            values.push(hashedPassword)
        } catch (hashError) {
            console.log(hashError)
            return response.status(500).json({ message: "Erro ao criptografar nova senha." })
        }
    }

    if (updates.length === 0) {
        return response.status(400).json({ message: "Nenhum campo fornecido para atualização." })
    }

    const updateCommand = `
        UPDATE edutec_biooceans
        SET ${updates.join(', ')}
        WHERE id = ?
    `
    values.push(userId)

    database.query(updateCommand, values, (error, result) => {
        if (error) {
            console.log(error)
            return response.status(500).json({ message: "Erro ao atualizar usuário." })
        }
        
        if (result.affectedRows === 0) {
            return response.status(404).json({ message: "Usuário não encontrado para atualização." })
        }

        response.json({ message: "Usuário atualizado com sucesso!" })
    })
})

// 6. Rota de Deleção (DELETE)
app.delete("/usuarios/:id", (request, response) => {
    const userId = request.params.id

    const deleteCommand = "DELETE FROM edutec_biooceans WHERE id = ?"

    database.query(deleteCommand, [userId], (error, result) => {
        if (error) {
            console.log(error)
            return response.status(500).json({ message: "Erro ao deletar usuário." })
        }

        if (result.affectedRows === 0) {
            return response.status(404).json({ message: "Usuário não encontrado." })
        }

        response.json({ message: "Usuário deletado com sucesso!" })
    })
})

// Inicialização do Servidor
app.listen(port, () => {
    console.log(`Servidor rodando na porta: ${port}`)
})