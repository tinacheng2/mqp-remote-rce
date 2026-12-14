const fs = require("fs");
const esgraph = require("esgraph");

//parse the AST
const ast_file = process.argv[2]
const ast_string = fs.readFileSync(ast_file)
const ast = JSON.parse(ast_string)


//create global scope CFG
const cfg_global = esgraph(ast);
const nodes = cfg_global[2];
const nodeIds = new Map(nodes.map((node, i) => [node, i]));

const edge_types = ["normal", "true", "false", "exception"];
const graph = {
    function: "__global__",
    nodes: nodes.map((node, i) => ({
        id: i,
        type: node.type ?? node.astNode?.type,
        callee: node.astNode?.callee ?? "None",
        loc: (node.type === "entry" || node.type === "exit") ? null : node.astNode?.loc ?? null,
        astNode: node.astNode ?? null
    })),

    edges: nodes.flatMap((node) =>
        node.next.map((successor) => ({
            source: nodeIds.get(node),
            target: nodeIds.get(successor),
            type: edge_types.find(type => node[type] === successor)
        }))
    )
};

fs.writeFileSync("cfg.json", JSON.stringify(graph, null, 2))



//create function scoped CFG for each function
const ast_nodes = ast.body

ast_nodes.forEach((node) => {
    if(node.type === "FunctionDeclaration"){ //look only at functions

    
        const fun_name = node.id.name //function name in ast
        const cfg_fun = esgraph(node.body) //generate the cfg
        const nodes_fun = cfg_fun[2] //extract the nodes
        const nodeIds_fun = new Map(nodes_fun.map((node, i) => [node, i])); //assign id to each node
        const edge_types = ["normal", "true", "false", "exception"] //edge types

        //create json structure
        const graph = {
            function: fun_name, //function name
            nodes: nodes_fun.map((node, i) => ({ //nodes
                id: i, //node id
                type: node.type ?? node.astNode?.type, //node type
                callee: node.astNode?.callee?.name ?? node.astNode?.callee?.property?.name ?? null, //function called
                obj: node.astNode?.callee?.object?.name ?? null, //its object
                params: node.astNode?.arguments ?? null, //arguments passed
                loc: (node.type === "entry" || node.type === "exit") ? null : node.astNode?.loc ?? null, //location in file
                astNode: node.astNode ?? null
            })),
            edges: nodes_fun.flatMap((node) => //iterate through each node
                node.next.map((successor) => ({ //iterate through each nodes successors
                    source: nodeIds_fun.get(node), //include edge from origin to successsor
                    target: nodeIds_fun.get(successor),
                    type: edge_types.find(type => node[type] === successor) //find the edge type
                })))       
        }

        fs.writeFileSync(`${fun_name}.json`, JSON.stringify(graph, null, 2)) //single file for each function CFG
    }
    
});



